"""v0.4 write-ahead recovery, all-monitor gate, and exact-request retry.
Single writer. No agent capabilities added. The publisher and monitors are injected
transport endpoints, not keys owned by the kernel. See README for deployment limits.
"""
import json, secrets, sqlite3, os, stat
from pathlib import Path
from contextlib import contextmanager
from .kernel import Kernel, Denied, canonical, digest, sign, verify, need, exact
from .hardened import WitnessedKernel, checkpoint, extension, trust_config
from .continuity import trust04, make_batch, validate_batch, consistency
from .rekor import ProofVerifier

class JournalKernel(Kernel):
    @contextmanager
    def tx(self):
        if not self.db.in_transaction:
            with super().tx(): yield
        else:
            self.db.execute('SAVEPOINT gie_operation')
            try: yield; self.db.execute('RELEASE gie_operation')
            except BaseException:
                self.db.execute('ROLLBACK TO gie_operation'); self.db.execute('RELEASE gie_operation'); raise


def check_owners(paths):
    """Conservative local POSIX DAC check. Cannot attest host root or remote IAM."""
    need(set(paths)>={'kernel_db','witness_db','publisher_key'} and sum(n.startswith('monitor_') and n.endswith('_key') for n in paths)>=2,'missing ownership roles')
    owners=[]
    for name,raw in paths.items():
        p=Path(raw).absolute(); need(p.resolve()==p,'symlink in protected path')
        s=p.stat(); need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid!=0 and not s.st_mode & 0o077,'protected file must be private, non-root-owned, regular and singly linked')
        need(not any(x.startswith('system.posix_acl') for x in os.listxattr(p)),'extended ACL unsupported')
        # Immediate parent must be controlled only by its owner; ancestors by root
        # or that same UID (otherwise an attacker can rename the protected tree).
        for d in p.parents:
            t=d.stat(); need(t.st_uid in (0,s.st_uid) and not t.st_mode & 0o022,'writable or foreign ancestor')
            need(not any(x.startswith('system.posix_acl') for x in os.listxattr(d)),'ancestor ACL unsupported')
        need(p.parent.stat().st_uid==s.st_uid,'protected directory owner mismatch')
        owners.append(s.st_uid)
    need(len(set(owners))==len(owners),'shared protected resource owner'); return dict(zip(paths,owners))


class DistributedKernel:
    def __init__(self,k,local_cfg,root,constitution,local_call,cfg,monitors,publisher,reader,*,allow_genesis=False,owner_paths=None,test_mode=False,crash=None):
        need(isinstance(k,JournalKernel),'atomic journal kernel required')
        self.k=k; self.trust=trust_config(local_cfg,root,constitution); self.cfg=trust04(cfg,root,constitution,local_cfg)
        if not test_mode:
            ownership=self.cfg['ownership']; exact(ownership,'paths uids')
            need(owner_paths==ownership['paths'],'ownership paths must be root-pinned')
            need(set(owner_paths)=={'kernel_db','witness_db','publisher_key'}|{'monitor_'+n+'_key' for n in self.cfg['monitors']},'ownership enrollment mismatch')
            need(check_owners(owner_paths)==ownership['uids'],'ownership mismatch with root-pinned UIDs')
            dbfile=k.db.execute('PRAGMA database_list').fetchone()[2]
            need(Path(owner_paths['kernel_db']).resolve()==Path(dbfile).resolve(),'ownership check not bound to kernel DB')
        need(set(monitors)==set(self.cfg['monitors']),'monitor enrollment mismatch')
        self.monitors=monitors; self.local=local_call; self.publisher=publisher; self.reader=reader; self.proofs=ProofVerifier(self.cfg['proof']); self.crash=crash or (lambda _:None); self.halted=False
        self.db=k.db
        # Fresh provisioning only; a rolled-back/missing journal is not auto-created.
        if allow_genesis:
            need(checkpoint(k)['payload']['seq']==1,'genesis requires fresh kernel')
            self.db.executescript('''CREATE TABLE IF NOT EXISTS v04_chain(seq INTEGER PRIMARY KEY,batch TEXT NOT NULL,uuid TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS v04_intents(id TEXT PRIMARY KEY,request TEXT NOT NULL,base TEXT,phase TEXT NOT NULL,batch TEXT,result TEXT,error TEXT,uuid TEXT);''')
        self.db.execute('SELECT seq FROM v04_chain LIMIT 1'); self.db.execute('SELECT id FROM v04_intents LIMIT 1')
        try:
            pending=self.pending(); self.check_continuity(pending,allow_genesis or bool(pending and json.loads(pending['request'])['op']=='genesis'))
            if pending:self.recover(pending)
            elif not self.last():
                need(allow_genesis,'unprovisioned distributed chain')
                self.start({'op':'genesis','args':{}},genesis=True)
            self.check_continuity(None,False)
        except Exception:
            self.halted=True; raise
    def fault(self,p): self.crash(p)
    def last(self):
        r=self.db.execute('SELECT batch FROM v04_chain ORDER BY seq DESC LIMIT 1').fetchone(); return json.loads(r[0]) if r else None
    def pending(self):
        rows=self.db.execute("SELECT * FROM v04_intents WHERE phase!='DONE'").fetchall(); need(len(rows)<=1,'multiple in-flight intents'); return rows[0] if rows else None
    def exchange(self,op,cp=None,entries=None):
        nonce=secrets.token_hex(32); req=sign(self.k.key,'kernel','witness_request',{'domain':self.trust['domain'],'policy':self.trust['policy'],'nonce':nonce,'op':op,'checkpoint':cp,'entries':entries or []})
        r=verify(self.local(req),'witness',self.trust['witness_public'],'witness_receipt'); exact(r,'domain policy nonce checkpoint')
        need(r['domain']==self.trust['domain'] and r['policy']==self.trust['policy'] and r['nonce']==nonce,'invalid witness response'); return r['checkpoint']
    def statuses(self,observe=None):
        results=[]
        for name,call in self.monitors.items():
            nonce=secrets.token_hex(32); req={'op':'status','nonce':nonce} if observe is None else {'op':'observe','nonce':nonce,'batch':observe[0],'uuid':observe[1]}
            try: response=call(req)
            except (OSError,TimeoutError) as e: raise Denied('monitor unavailable: '+name) from e
            r=verify(response,name,self.cfg['monitors'][name],'v04_status'); exact(r,'domain policy nonce time seq hash tree')
            need(r['domain']==self.cfg['domain'] and r['policy']==self.cfg['policy'] and r['nonce']==nonce and type(r['time']) is int and 0<=self.k.clock()-r['time']<=self.cfg['max_age'],'stale or wrong monitor response')
            need(type(r['seq']) is int and r['seq']>=0 and ((r['seq']==0 and r['hash'] is None and r['tree'] is None) or (r['seq']>0 and r['hash'] is not None and r['tree'] is not None)),'bad monitor head'); results.append(r)
            if observe is not None:self.fault('after_monitor_'+name)
        need(len(results)>=self.cfg['quorum'],'monitor quorum unavailable')
        heads=sorted([r['tree'] for r in results if r['tree']],key=lambda x:x['size'])
        for a,b in zip(heads,heads[1:]): consistency(a['size'],b['size'],a['root'],b['root'],self.reader.consistency(a['size'],b['size']))
        return results
    def chain_check(self):
        previous=None
        for r in self.db.execute('SELECT * FROM v04_chain ORDER BY seq'):
            b=json.loads(r['batch']); p=validate_batch(b,self.cfg,previous); need(p['seq']==r['seq'],'local chain index mismatch'); previous=b
        return previous
    def check_continuity(self,pending=None,genesis=False):
        last=self.chain_check(); local=checkpoint(self.k); base=last['payload']['checkpoints'][-1] if last else None
        in_flight=json.loads(pending['batch']) if pending and pending['batch'] else None
        if in_flight:validate_batch(in_flight,self.cfg,last)
        expected=in_flight['payload']['checkpoints'][-1] if in_flight else base
        if expected is None:need(genesis and local['payload']['seq']==1,'missing anchored state')
        else:need(local==expected,'local state does not match durable chain or intent')
        remote=self.exchange('status'); need(remote==base or (in_flight is not None and remote==expected),'local witness divergence')
        for r in self.statuses():
            s=r['seq']; row=self.db.execute('SELECT batch FROM v04_chain WHERE seq=?',(s,)).fetchone()
            if s==0:need(last is None,'monitor lost previously acknowledged history')
            elif row:need(digest(json.loads(row[0]))==r['hash'],'monitor chain fork')
            elif in_flight and s==in_flight['payload']['seq']:need(digest(in_flight)==r['hash'],'pending monitor fork')
            else:raise Denied('external monitor ahead: rollback or divergence')
            if last:need(s>=last['payload']['seq'],'monitor behind committed head')
        return last
    def handle(self,request):
        need(type(request) is dict and request.get('op') not in ('genesis','batch'),'internal operation')
        return self._handle(request)
    def handle_many(self,requests):
        # Operator-side coalescing; individual role authentication is unchanged.
        self.validate_group(requests)
        return self._handle({'op':'batch','args':{'requests':requests}})
    @staticmethod
    def validate_group(requests):
        need(type(requests) is list and 1<=len(requests)<=31,'bounded batch required')
        for r in requests:
            exact(r,'op args'); need(r['op'] in ('register','submit','authorize','propose_spec','outcome','heartbeat','query'),'high-value or unknown operation cannot be batched')
        need(len(set(digest(r) for r in requests))==len(requests),'duplicate grouped request')
    def _handle(self,request):
        need(not self.halted,'kernel halted'); exact(request,'op args')
        try:
            need(self.pending() is None,'unfinished intent; restart required')
            try:self.check_continuity()
            except Exception:self.halted=True; raise
            old=self.db.execute('SELECT * FROM v04_intents WHERE id=?',(digest(request),)).fetchone()
            if old:
                need(old['request']==canonical(request).decode() and old['phase']=='DONE','request mismatch')
                return self.result(old)
            return self.start(request)
        except Denied:
            if self.pending():self.halted=True
            raise
        except Exception as e:self.halted=True; raise Denied('distributed transition unavailable') from e
    def start(self,request,genesis=False):
        rid=digest(request); base=self.last(); self.db.execute('INSERT INTO v04_intents VALUES(?,?,?,?,NULL,NULL,NULL,NULL)',(rid,canonical(request).decode(),digest(base) if base else None,'PREPARED'))
        self.fault('after_intent'); self.recover(self.pending()); return self.result(self.db.execute('SELECT * FROM v04_intents WHERE id=?',(rid,)).fetchone())
    def recover(self,row):
        rid=row['id']; request=json.loads(row['request']); need(digest(request)==rid,'intent request changed'); last=self.last(); need(row['base']==(digest(last) if last else None),'intent base mismatch')
        if row['phase']=='PREPARED':
            with self.k.tx():
                error=None; result=None; cps=[]
                if request['op']=='batch':
                    exact(request['args'],'requests'); rs=request['args']['requests']; self.validate_group(rs); result=[]
                    for r in rs:
                        sub_result,sub_error=self.apply(r); item={'id':digest(r),'result':sub_result,'error':sub_error}; result.append(item)
                        self.k.log('V04_GROUP_ITEM',{'request':digest(r),'result':digest(sub_result),'error':digest(sub_error)})
                        cps.append(checkpoint(self.k))
                elif request['op']!='genesis':result,error=self.apply(request)
                if request['op']!='genesis':self.k.log('V04_RESULT',{'request':rid,'result':digest(result),'error':digest(error)})
                cp=checkpoint(self.k); b=make_batch(self.k.key,cps+[cp],last['payload']['seq']+1 if last else 1,digest(last) if last else None)
                self.db.execute("UPDATE v04_intents SET phase='LOCAL',batch=?,result=?,error=? WHERE id=?",(canonical(b).decode(),canonical(result).decode(),error,rid))
                self.fault('during_local_transaction')
            self.fault('after_local')
        row=self.pending(); need(row is not None and row['phase']=='LOCAL','invalid recovery phase')
        b=json.loads(row['batch']); validate_batch(b,self.cfg,last); cp=b['payload']['checkpoints'][-1]
        need(cp==checkpoint(self.k),'pending state changed')
        if request['op']!='genesis': self.check_result(row)
        base=last['payload']['checkpoints'][-1] if last else None; remote=self.exchange('status')
        if remote!=cp:
            need(remote==base,'witness diverged during recovery'); need(self.exchange('append',cp,extension(self.k,base['payload']['seq'] if base else 0))==cp,'witness append mismatch')
        self.fault('after_witness')
        # Publisher must be idempotent for exact batch commitment. Persisted wire body is required in production.
        if row['uuid'] is None:
            uid=self.publisher(b); self.fault('after_publish_before_record'); self.db.execute('UPDATE v04_intents SET uuid=? WHERE id=?',(uid,rid))
        else:uid=row['uuid']
        self.fault('after_uuid_record')
        self.proofs.verify(b,self.reader.get(uid)); self.fault('after_inclusion')
        reports=self.statuses((b,uid)); need(all(x['seq']==b['payload']['seq'] and x['hash']==digest(b) for x in reports),'monitor acknowledgement mismatch')
        self.fault('after_monitors')
        with self.k.tx():
            self.db.execute('INSERT INTO v04_chain VALUES(?,?,?)',(b['payload']['seq'],canonical(b).decode(),uid)); self.db.execute("UPDATE v04_intents SET phase='DONE' WHERE id=?",(rid,)); self.fault('during_final_transaction')
        self.fault('after_final_before_reply')
    def apply(self,r):
        try:return self.dispatch(r),None
        except Denied as e:return None,str(e).encode('ascii','backslashreplace').decode()[:200]
    def dispatch(self,r):
        if r.get('op')=='heartbeat':
            exact(r,'op args'); exact(r['args'],'request')
            def work():
                q=self.k.authenticate(r['args']['request'],'runtime','heartbeat'); exact(q,'domain nonce time')
                need(q['domain']==self.k.p['domain'] and type(q['time']) is int and 0<=self.k.clock()-q['time']<=60 and type(q['nonce']) is str and len(q['nonce'])==64,'invalid heartbeat')
                h=digest(r['args']['request']); need(self.db.execute('SELECT 1 FROM objects WHERE hash=?',(h,)).fetchone() is None,'heartbeat replay')
                self.k.archive(r['args']['request']); self.k.log('HEARTBEAT',{'request':h}); return {'heartbeat':True}
            return self.k.operate('heartbeat',work)
        return WitnessedKernel.dispatch(self,r)
    def check_result(self,row):
        # Signed audit event binds the cached result to the request, including denials.
        event=self.db.execute("SELECT event FROM log WHERE seq=?",(json.loads(row['batch'])['payload']['checkpoints'][-1]['payload']['seq'],)).fetchone()
        need(event is not None,'missing result audit event'); p=self.k.authenticate(json.loads(event[0]),'kernel','audit')
        need(p['event']=='V04_RESULT' and p['data']=={'request':row['id'],'result':digest(json.loads(row['result'])),'error':digest(row['error'])},'cached result tampering')
    def result(self,row):
        need(row['phase']=='DONE','not acknowledged')
        if json.loads(row['request'])['op']!='genesis':self.check_result(row)
        if row['error'] is not None:raise Denied(row['error'])
        return json.loads(row['result'])
