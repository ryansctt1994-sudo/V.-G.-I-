import copy, json, sqlite3, tempfile, unittest, uuid, urllib.error, os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from gie.kernel import *
from gie.demo import *
from gie.hardened import Witness, checkpoint
from gie.continuity import *
from gie.distributed import JournalKernel, DistributedKernel, check_owners
from gie.rekor import *
from gie.rekor04 import Publisher
from test_transparency import FixtureLog, tree, decode

# RFC 6962 SUBPROOF generator independent of the verifier implementation.
def subproof(m, xs, complete=True):
    n=len(xs)
    if m==n:return [] if complete else [tree(xs).hex()]
    k=1<<((n-1).bit_length()-1)
    if m<=k:return subproof(m,xs[:k],complete)+[tree(xs[k:]).hex()]
    return subproof(m-k,xs[k:],False)+[tree(xs[:k]).hex()]

class LocalLog(FixtureLog):
    def __init__(self,clock):
        super().__init__(clock); self.proofs=ProofVerifier(self.descriptor); self.key=self.publisher; self.fail_posts=0; self.lost=False; self.posts=0
    def get(self,uid):
        if not any(leaf(b).hex()==uid for b in self.leaves):raise urllib.error.HTTPError('https://fixture',404,'missing',{},None)
        return super().get(uid)
    def consistency(self,m,n):return subproof(m,self.leaves[:n]) if m!=n else []
    def request(self,path,data):
        self.posts+=1
        if self.offline:raise OSError('offline')
        if self.fail_posts:
            self.fail_posts-=1; raise urllib.error.HTTPError('https://fixture',429,'rate',{'Retry-After':'3'},None)
        need(path=='/api/v1/log/entries','unexpected mock endpoint')
        if data not in self.leaves:self.leaves.append(data);self.times.append(self.clock())
        if self.lost:self.lost=False;raise OSError('lost POST response')
        uid=leaf(data).hex(); _,e=decode(self.get(uid));return {uid:e}

class Crash(BaseException):pass

class DistributedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name);self.now=1700000000;self.clock=lambda:self.now
        k,self.keys,self.policy=bootstrap(self.p/'kernel.db'); k.db.close();self.root=pub(self.keys['root']);self.k=JournalKernel(self.p/'kernel.db',self.policy,self.root,self.keys['kernel'],self.clock);self.addCleanup(lambda:self.k.db.close())
        self.keys['witness']=ed25519.Ed25519PrivateKey.generate();self.local=sign(self.keys['root'],'root','v02_trust',{'version':'0.2','domain':self.k.p['domain'],'policy':self.k.policy_hash,'witness_public':pub(self.keys['witness'])})
        self.log=LocalLog(self.clock);self.mkeys={n:ed25519.Ed25519PrivateKey.generate() for n in ('a','b')}
        self.cfg=sign(self.keys['root'],'root','v04_trust',{'domain':self.k.p['domain'],'policy':self.k.policy_hash,'kernel_public':pub(self.keys['kernel']),'local':digest(self.local),'monitors':{n:pub(k) for n,k in self.mkeys.items()},'quorum':2,'proof':self.log.descriptor,'max_age':300,'ownership':None})
        self.wpath=self.p/'witness.db';Witness.provision(self.wpath);self.w=Witness(self.wpath,self.keys['witness'],self.policy,self.root,self.local);self.addCleanup(self.w.db.close)
        self.mon={}
        for n,key in self.mkeys.items():
            path=self.p/(n+'.db');Monitor.provision(path);self.mon[n]=Monitor(path,n,key,self.cfg['payload'],self.log,self.clock);self.addCleanup(self.mon[n].db.close)
        self.calls={n:m.handle for n,m in self.mon.items()};self.delays=[];Publisher.provision(self.p/'publisher.db');self.publisher=Publisher(self.p/'publisher.db',self.log,lambda b:verify(b,'kernel',pub(self.keys['kernel']),'v04_batch'),self.delays.append);self.addCleanup(self.publisher.db.close)
        self.h=self.wrap(gen=True)
    def wrap(self,gen=False,crash=None):return DistributedKernel(self.k,self.local,self.root,self.policy,self.w.handle,self.cfg,self.calls,self.publisher,self.log,allow_genesis=gen,test_mode=True,crash=crash)
    def rpc(self,op,**args):return self.h.handle({'op':op,'args':args})
    def auth(self):
        c=self.rpc('register',request=sign(self.keys['generator'],'generator','register',{'domain':self.k.p['domain'],'artifact':blob_digest(ARTIFACT),'request_id':uuid.uuid4().hex}));d=self.rpc('submit',veb=evidence(self.k,self.keys,c));a=self.rpc('authorize',decision=d,approval=approve(self.k,self.keys,d));return c,a
    def consume_request(self,a):return {'op':'consume','args':{'authorization':a,'request':deploy_request(self.k,self.keys,a),'artifact_hex':ARTIFACT.hex()}}
    def snapshot(self,db):
        dest=sqlite3.connect(':memory:');db.backup(dest);self.addCleanup(dest.close);return dest
    def restart(self):
        self.k.db.close();self.k=JournalKernel(self.p/'kernel.db',self.policy,self.root,self.keys['kernel'],self.clock);self.h=self.wrap()
    def test_real_lifecycle_and_retry(self):
        c,a=self.auth();req=self.consume_request(a);r=self.h.handle(req);self.assertEqual(r['kind'],'release_receipt');n=len(self.log.leaves);self.restart();self.assertEqual(self.h.handle(req),r);self.assertEqual(len(self.log.leaves),n);self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'CONSUMED')
    def test_triple_rollback(self):
        c,a=self.auth();stores=[self.k.db,self.w.db,self.publisher.db];snapshots=[self.snapshot(db) for db in stores]; self.h.handle(self.consume_request(a))
        for snap,db in zip(snapshots,stores):snap.backup(db)
        # Roll back one monitor as well: the other untouched monitor must veto.
        self.mon['a'].db.execute('DELETE FROM chain WHERE seq>4')
        with self.assertRaises(Denied):self.restart()
        self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'AUTHORIZED')
    def test_all_monitor_rollback_expected_limit(self):
        # Deliberate counterexample, not a security success: with every freshness
        # authority rolled back, an older included prefix is still valid.
        c,a=self.auth();stores=[self.k.db,self.w.db,self.publisher.db,self.mon['a'].db,self.mon['b'].db];snaps=[self.snapshot(db) for db in stores];req=self.consume_request(a);self.h.handle(req);newer=len(self.log.leaves)
        for snap,db in zip(snaps,stores):snap.backup(db)
        self.restart();self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'AUTHORIZED');self.assertEqual(len(self.log.leaves),newer)
        self.now+=1;self.h.handle(req);self.assertGreater(len(self.log.leaves),newer)
        print('EXPECTED LIMIT: all freshness stores rolled back; repeated logical consumption was admitted')
    def test_quorum_unreachable(self):
        self.calls['b']=lambda r:(_ for _ in ()).throw(OSError('offline'))
        with self.assertRaises(Denied):self.auth()
        with self.assertRaises(Denied):self.wrap()
    def test_log_outage_recovery(self):
        c,a=self.auth();req=self.consume_request(a);self.log.offline=True
        with self.assertRaises(Denied):self.h.handle(req)
        self.log.offline=False;self.restart();self.assertEqual(self.h.handle(req)['kind'],'release_receipt')
    def test_outage_after_local_and_witness_commit(self):
        c,a=self.auth();req=self.consume_request(a)
        def fail(point):
            if point=='after_witness':self.log.offline=True
        self.h.crash=fail
        with self.assertRaises(Denied):self.h.handle(req)
        self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'CONSUMED')
        self.assertIsNotNone(self.h.pending());self.assertEqual(len(self.log.leaves),4)
        self.log.offline=False;self.restart();r=self.h.handle(req);self.assertEqual(r['kind'],'release_receipt');self.assertEqual(len(self.log.leaves),5)
    def test_rate_limit_backoff(self):
        self.log.fail_posts=2;self.auth();self.assertEqual(self.delays[:2],[3,3])
    def test_lost_post_response(self):
        c,a=self.auth();self.log.lost=True;req=self.consume_request(a);n=len(self.log.leaves);self.h.handle(req);self.assertEqual(len(self.log.leaves),n+1)
    def test_chain_gap_fork_repeated(self):
        old=self.h.last();cp=checkpoint(self.k);cfg=self.cfg['payload']
        for seq,prev in [(3,digest(old)),(2,'sha256:'+'0'*64),(1,None)]:
            with self.assertRaises(Denied):validate_batch(make_batch(self.k.key,[cp],seq,prev),cfg,old)
        # Exact retry accepted only with the originally observed UUID.
        with self.assertRaises(Denied):self.mon['a'].observe(old,'0'*64)
    def test_trace_refinement_crash_and_recovery(self):
        from gie.model_v04 import replay
        c,a=self.auth();req=self.consume_request(a); trace=[(0,0,0,False)]; base=self.h.last()['payload']['seq']
        def observe(point):
            a,b=[int(self.mon[n].latest()[0]['payload']['seq']>base) for n in ('a','b')]
            included=len(self.log.leaves)>base
            phases={'after_intent':1,'after_local':2,'after_witness':3,'after_publish_before_record':4,'after_uuid_record':4,'after_inclusion':4,'after_monitor_a':5,'after_monitor_b':6,'after_monitors':6,'after_final_before_reply':7}
            if point in phases:trace.append((phases[point],a,b,included))
            if point=='after_monitor_a':raise Crash(point)
        self.h.crash=observe
        with self.assertRaises(Crash):self.h.handle(req)
        self.k.db.close();self.k=JournalKernel(self.p/'kernel.db',self.policy,self.root,self.keys['kernel'],self.clock)
        # Reopen with a non-crashing recorder. A repeated publication/ack is a stutter.
        def resumed(point):
            a,b=[int(self.mon[n].latest()[0]['payload']['seq']>base) for n in ('a','b')]
            if point in ('after_monitor_a','after_monitor_b','after_monitors','after_final_before_reply'):
                phase={'after_monitor_a':5,'after_monitor_b':6,'after_monitors':6,'after_final_before_reply':7}[point]; trace.append((phase,a,b,len(self.log.leaves)>base))
        self.h=self.wrap(crash=resumed);self.h.handle(req);trace.append((8,1,1,True));self.assertTrue(replay(trace),trace)
        self.assertFalse(replay([(0,0,0,False),(8,0,0,False)]))
        print('REFINEMENT actual crash/restart projections:',trace)
    def test_spec_activation_crash(self):
        p=sign(self.keys['specifier'],'specifier','spec_proposal',{'domain':self.k.p['domain'],'old_spec':self.k.active()['spec'],'new_spec':digest({'new':1}),'epoch':0,'justification':'test'});cid=self.rpc('propose_spec',proposal=p)
        a=sign(self.keys['approver'],'approver','spec_approval',{'domain':self.k.p['domain'],'proposal':cid,'epoch':0});r={'op':'approve_spec','args':{'approval':a}}
        self.h.crash=lambda point:(_ for _ in ()).throw(Crash(point)) if point=='after_monitor_a' else None
        with self.assertRaises(Crash):self.h.handle(r)
        self.restart();self.assertEqual(self.h.handle(r),p['payload']['new_spec']);self.assertEqual(self.k.active()['epoch'],1)
    def test_actual_grouped_publication(self):
        rs=[{'op':'register','args':{'request':sign(self.keys['generator'],'generator','register',{'domain':self.k.p['domain'],'artifact':blob_digest(ARTIFACT),'request_id':uuid.uuid4().hex})}} for _ in range(3)]
        before=len(self.log.leaves); result=self.h.handle_many(rs); self.assertEqual(len(self.log.leaves),before+1); self.assertEqual(len(self.h.last()['payload']['checkpoints']),4)
        self.assertTrue(all(x['result']['kind']=='challenge' and x['error'] is None for x in result)); self.restart(); self.assertEqual(self.h.handle_many(rs),result)
        with self.assertRaises(Denied):self.h.handle_many([{'op':'consume','args':{}}])
        with self.assertRaises(Denied):self.h.handle({'op':'batch','args':{'requests':rs}})
    def test_batch_merkle_multiple(self):
        old=self.h.last();c,a=self.auth();b=self.h.last(); rows=[json.loads(r[0])['payload']['checkpoints'][0] for r in self.k.db.execute('SELECT batch FROM v04_chain WHERE seq>1 ORDER BY seq')]; batch=make_batch(self.k.key,rows,2,digest(old));validate_batch(batch,self.cfg['payload'],old)
        p=copy.deepcopy(batch['payload']);p['root']='sha256:'+'0'*64
        with self.assertRaises(Denied):validate_batch(sign(self.k.key,'kernel','v04_batch',p),self.cfg['payload'],old)
    def test_cache_tamper(self):
        c,a=self.auth();req=self.consume_request(a);self.h.handle(req);self.k.db.execute("UPDATE v04_intents SET result='null' WHERE id=?",(digest(req),))
        with self.assertRaises(Denied):self.h.handle(req)
    def test_scheduled_poll_and_unknown_preimage(self):
        from gie.poll_monitor import poll
        self.auth(); feed=[{'batch':json.loads(r[0]),'uuid':r[1]} for r in self.k.db.execute('SELECT batch,uuid FROM v04_chain ORDER BY seq')]
        self.log.search=lambda query:[r['uuid'] for r in feed]
        self.assertEqual(poll(self.mon['a'],self.log,feed)['payload']['seq'],4)
        self.log.search=lambda query:['f'*64]
        with self.assertRaises(Denied):poll(self.mon['a'],self.log,feed)
    def test_monitor_replay(self):
        self.calls['a']=lambda r:self.mon['a'].status('0'*64)
        with self.assertRaises(Denied):self.wrap()
    def test_monitor_silence(self):
        self.now+=301
        with self.assertRaises(Denied):self.wrap()
    def test_cross_monitor_signed_split_view(self):
        def lie(r):
            p=copy.deepcopy(self.mon['b'].status(r['nonce'])['payload']);p['tree']['root']='0'*64
            return sign(self.mkeys['b'],'b','v04_status',p)
        self.calls['b']=lie
        with self.assertRaises(Denied):self.wrap()
    def test_same_size_fork(self):
        b=self.h.last();self.mon['a'].db.execute("UPDATE chain SET meta=?",(canonical({**self.mon['a'].latest()[1],'root':'0'*64}).decode(),))
        with self.assertRaises(Denied):self.wrap()
    def test_no_new_authority(self):
        c,a=self.auth();req=self.consume_request(a);req['args']['artifact_hex']='00'
        with self.assertRaises(Denied):self.h.handle(req)
        self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'AUTHORIZED')
    def test_ownership_missing(self):
        with self.assertRaises(Denied):DistributedKernel(self.k,self.local,self.root,self.policy,self.w.handle,self.cfg,self.calls,self.publisher,self.log)
    @unittest.skipUnless(os.geteuid()==0,'positive ownership test requires root to provision UIDs')
    def test_distinct_real_uids(self):
        with tempfile.TemporaryDirectory(dir='/var/lib') as d:
            base=Path(d);base.chmod(0o755);paths={}
            for uid,n in enumerate(('kernel_db','witness_db','publisher_key','monitor_a_key','monitor_b_key'),42001):
                dr=base/n;dr.mkdir(mode=0o700);f=dr/'resource';f.write_bytes(b'x');f.chmod(0o600);os.chown(f,uid,uid);os.chown(dr,uid,uid);paths[n]=f
            self.assertEqual(len(set(check_owners(paths).values())),5)
            os.chown(paths['monitor_b_key'],42004,42004);os.chown(paths['monitor_b_key'].parent,42004,42004)
            with self.assertRaises(Denied):check_owners(paths)
    def test_shared_uid_rejected(self):
        with self.assertRaises(Denied):check_owners({n:self.p/'kernel.db' for n in ('kernel_db','witness_db','publisher_key','monitor_a_key','monitor_b_key')})

# Each crash gets its own test and clean stores. Crash simulation closes/reopens
# SQLite kernel connection; BaseException interrupts at precise boundary.
def crash_test(point):
    def test(self):
        c,a=self.auth();req=self.consume_request(a);self.h.crash=lambda p:(_ for _ in ()).throw(Crash(p)) if p==point else None
        with self.assertRaises(Crash):self.h.handle(req)
        self.restart();r=self.h.handle(req);self.assertEqual(r['kind'],'release_receipt');self.assertEqual(self.h.handle(req),r)
        events=[json.loads(x[0])['payload']['event'] for x in self.k.db.execute('SELECT event FROM log')];self.assertEqual(events.count('CONSUMED'),1);self.assertEqual(len(self.log.leaves),5)
    return test
for point in ('after_intent','during_local_transaction','after_local','after_witness','after_publish_before_record','after_uuid_record','after_inclusion','after_monitor_a','after_monitor_b','after_monitors','during_final_transaction','after_final_before_reply'):
    setattr(DistributedTests,'test_crash_'+point,crash_test(point))

class ConsistencyTests(unittest.TestCase):
    def test_all_prefix_pairs(self):
        xs=[bytes([i]) for i in range(1,33)]
        for n in range(1,33):
            for m in range(1,n+1):
                proof=subproof(m,xs[:n]) if m!=n else []
                consistency(m,n,tree(xs[:m]).hex(),tree(xs[:n]).hex(),proof)
                if proof:
                    with self.assertRaises(Denied):consistency(m,n,tree(xs[:m]).hex(),tree(xs[:n]).hex(),['0'*64]+proof[1:])
    def test_bad_size_and_extra(self):
        for m,n,p in [(3,2,[]),(0,2,[]),(1,1,['0'*64])]:
            with self.assertRaises(Denied):consistency(m,n,'0'*64,'0'*64,p)
