import base64, copy, json, sqlite3, tempfile, unittest, uuid
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from gie.kernel import *
from gie.demo import *
from gie.hardened import Witness, checkpoint
from gie.transparency import TransparencyWitness, TransparencyKernel
from gie.rekor import *

# Wire-compatible synthetic Rekor log, not the public service. Real ECDSA and Merkle proofs.
def tree(leaves):
    if len(leaves)==1:return leaf(leaves[0])
    n=1<<(len(leaves)-1).bit_length()-1
    return node(tree(leaves[:n]),tree(leaves[n:]))
def path(leaves,i):
    if len(leaves)==1:return []
    n=1<<(len(leaves)-1).bit_length()-1
    return path(leaves[:n],i)+[tree(leaves[n:]).hex()] if i<n else path(leaves[n:],i-n)+[tree(leaves[:n]).hex()]
class FixtureLog:
    def __init__(self,clock):
        self.clock=clock; self.log=ec.generate_private_key(ec.SECP256R1()); self.publisher=ec.generate_private_key(ec.SECP256R1()); self.leaves=[]; self.times=[]; self.gets=0; self.offline=False; self.promise_only=False
        self.descriptor={'log_public':pem(self.log.public_key()),'publisher_public':pem(self.publisher.public_key()),'origin':'fixture.example - 123','signer':'fixture.example'}
    def publish(self,cp):
        if self.offline: raise OSError('log offline')
        body=canonical(make_body(cp,self.publisher)); self.leaves.append(body); self.times.append(self.clock()); e=self.get(leaf(body).hex())
        if self.promise_only:
            uid,ent=decode(e); del ent['verification']['inclusionProof']; return encode_entry(uid,ent)
        return e
    def get(self,uid):
        self.gets+=1
        if self.offline: raise OSError('log offline')
        i=next(i for i,b in enumerate(self.leaves) if leaf(b).hex()==uid); body=self.leaves[i]; root=tree(self.leaves); lid=sha(der(self.log.public_key())); size=len(self.leaves)
        note=f'{self.descriptor["origin"]}\n{size}\n{b64(root)}\n'; note_sig=b64(lid[:4]+self.log.sign(note.encode(),ec.ECDSA(hashes.SHA256())))
        ent={'body':b64(body),'integratedTime':self.times[i],'logID':lid.hex(),'logIndex':i}
        ent['verification']={'signedEntryTimestamp':b64(self.log.sign(canonical(ent),ec.ECDSA(hashes.SHA256()))),'inclusionProof':{'checkpoint':note+'\n— '+self.descriptor['signer']+' '+note_sig+'\n','logIndex':i,'treeSize':size,'rootHash':root.hex(),'hashes':path(self.leaves,i)}}
        return encode_entry(uid,ent)
def decode(e):
    p=json.loads(un64(e)); return p['uuid'],p['entry']

class TransparencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.p=Path(self.tmp.name); self.now=1700000000; self.clock=lambda:self.now
        self.k,self.keys,self.policy=bootstrap(self.p/'kernel.db'); self.k.clock=self.clock; self.addCleanup(self.k.db.close)
        self.root=pub(self.keys['root']); self.keys['witness']=ed25519.Ed25519PrivateKey.generate(); self.keys['external']=ed25519.Ed25519PrivateKey.generate()
        def cfg(role): return sign(self.keys['root'],'root','v02_trust',{'version':'0.2','domain':self.k.p['domain'],'policy':self.k.policy_hash,'witness_public':pub(self.keys[role])})
        self.local=cfg('witness'); self.ext=cfg('external'); self.log=FixtureLog(self.clock)
        self.cfg=sign(self.keys['root'],'root','v03_trust',{'version':'0.3','domain':self.k.p['domain'],'policy':self.k.policy_hash,'local':digest(self.local),'external':digest(self.ext),'proof':self.log.descriptor,'max_silence':120})
        Witness.provision(self.p/'local.db'); self.w=Witness(self.p/'local.db',self.keys['witness'],self.policy,self.root,self.local); self.addCleanup(self.w.db.close)
        TransparencyWitness.provision(self.p/'remote.db'); self.remote=TransparencyWitness(self.p/'remote.db',self.keys['external'],self.policy,self.root,self.local,self.ext,self.cfg,self.log,self.clock); self.addCleanup(self.remote.db.close)
        self.h=self.wrap(True)
    def wrap(self,gen=False,call=None):return TransparencyKernel(self.k,self.local,self.root,self.policy,self.w.handle,self.ext,self.cfg,call or self.remote.handle,gen)
    def rpc(self,op,**args):return self.h.handle({'op':op,'args':args})
    def reg(self):return self.rpc('register',request=sign(self.keys['generator'],'generator','register',{'domain':self.k.p['domain'],'artifact':blob_digest(ARTIFACT),'request_id':uuid.uuid4().hex}))
    def auth(self):
        c=self.reg(); d=self.rpc('submit',veb=evidence(self.k,self.keys,c)); a=self.rpc('authorize',decision=d,approval=approve(self.k,self.keys,d)); return c,a
    def consume(self,a):return self.rpc('consume',authorization=a,request=deploy_request(self.k,self.keys,a),artifact_hex=ARTIFACT.hex())
    def test_full_release(self):
        c,a=self.auth(); r=self.consume(a); self.assertEqual(r['kind'],'release_receipt'); self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'CONSUMED'); self.assertEqual(len(self.log.leaves),5)
        self.assertEqual(self.remote.health()['sequence'],5)
    def test_restart_fetches_log(self):
        n=self.log.gets; self.wrap(); self.assertGreater(self.log.gets,n)
    def test_dual_rollback(self):
        c,a=self.auth(); kb=sqlite3.connect(':memory:'); wb=sqlite3.connect(':memory:'); self.addCleanup(kb.close); self.addCleanup(wb.close); self.k.db.backup(kb); self.w.db.backup(wb)
        self.consume(a); kb.backup(self.k.db); wb.backup(self.w.db)
        self.assertEqual(self.w.latest(),checkpoint(self.k)); self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'AUTHORIZED')
        with self.assertRaises(Denied):self.wrap()
        with self.assertRaises(Denied):self.consume(a)
    def test_log_offline_before_commit(self):
        self.log.offline=True
        with self.assertRaises(Denied):self.reg()
        self.assertTrue(self.h.halted)
    def test_promise_not_inclusion(self):
        c,a=self.auth(); self.log.promise_only=True
        with self.assertRaises(Denied):self.consume(a)
        self.assertTrue(self.h.halted)
        with self.assertRaises(Denied):self.wrap()
    def test_publication_failure_after_commit(self):
        c,a=self.auth(); self.log.publish=lambda _: (_ for _ in ()).throw(OSError('upload failed'))
        with self.assertRaises(Denied):self.consume(a)
        self.assertTrue(self.h.halted); self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'CONSUMED')
        with self.assertRaises(Denied):self.wrap()
    def test_fresh_receipt_replay(self):
        req=sign(self.keys['kernel'],'kernel','witness_request',{'domain':self.k.p['domain'],'policy':self.k.policy_hash,'nonce':'a'*64,'op':'status','checkpoint':None,'entries':[]}); r=self.remote.handle(req)
        with self.assertRaises(Denied):self.wrap(call=lambda _:r)
    def test_tampered_proof(self):
        def bad(req):
            r=self.remote.handle(req); uid,e=decode(r['entry']); e['verification']['inclusionProof']['rootHash']='0'*64; return {**r,'entry':encode_entry(uid,e)}
        with self.assertRaises(Denied):self.wrap(call=bad)
    def test_wrong_checkpoint_proof(self):
        old=self.h.anchor; self.reg()
        with self.assertRaises(Denied):self.h.proofs.verify(checkpoint(self.k),old)
    def test_heartbeat_and_silence(self):
        self.now+=100; self.assertTrue(self.remote.health()['healthy']); req=sign(self.keys['runtime'],'runtime','heartbeat',{'domain':self.k.p['domain'],'nonce':'b'*64,'time':self.now}); self.rpc('heartbeat',request=req)
        self.now+=100; self.assertTrue(self.remote.health()['healthy']); self.now+=21; self.assertFalse(self.remote.health()['healthy'])
        with self.assertRaises(Denied):self.reg()
    def test_generator_heartbeat_denied(self):
        with self.assertRaises(Denied):self.rpc('heartbeat',request=sign(self.keys['generator'],'runtime','heartbeat',{'domain':self.k.p['domain'],'nonce':'b'*64,'time':self.now}))
    def test_spec_activation_gated(self):
        p=sign(self.keys['specifier'],'specifier','spec_proposal',{'domain':self.k.p['domain'],'old_spec':self.k.active()['spec'],'new_spec':digest({'new':1}),'epoch':0,'justification':'test'}); cid=self.rpc('propose_spec',proposal=p)
        a=sign(self.keys['approver'],'approver','spec_approval',{'domain':self.k.p['domain'],'proposal':cid,'epoch':0}); self.log.promise_only=True
        with self.assertRaises(Denied):self.rpc('approve_spec',approval=a)
        self.assertTrue(self.h.halted); self.assertEqual(self.k.active()['epoch'],1)
    def test_registry_missing_anchor(self):
        self.remote.db.execute('DELETE FROM anchors')
        with self.assertRaises(Denied):self.wrap()
    def test_non_power_of_two_paths(self):
        for _ in range(7):self.reg()
        for b in self.log.leaves:
            uid=leaf(b).hex(); _,ent=decode(self.log.get(uid)); p=ent['verification']['inclusionProof']; self.assertEqual(merkle_root(b,p['logIndex'],p['treeSize'],p['hashes']),tree(self.log.leaves))
    def test_signed_checkpoint_forgery(self):
        uid,e=decode(self.h.anchor); e['verification']['inclusionProof']['checkpoint']=e['verification']['inclusionProof']['checkpoint'].replace('fixture.example - 123','fixture.example - 456')
        with self.assertRaises(Denied):self.h.proofs.verify(checkpoint(self.k),encode_entry(uid,e))
    def test_adapter_v1_request_and_lookup(self):
        adapter=RekorV1('https://fixture.example',self.log.descriptor,self.log.publisher)
        cp=checkpoint(self.k); requests=[]
        def request(path,data=None):
            requests.append(path)
            if data is not None:
                b=json.loads(data); self.assertEqual(b['spec']['data']['hash']['value'],sha(canonical(cp)).hex())
                self.log.leaves.append(data); self.log.times.append(self.now); uid=leaf(data).hex()
            else: uid=path.rsplit('/',1)[1]
            uid,ent=decode(self.log.get(uid)); return {uid:ent}
        adapter.request=request; encoded=adapter.publish(cp); meta=adapter.proofs.verify(cp,encoded)
        adapter.proofs.verify(cp,adapter.get(meta['uuid'])); self.assertEqual(requests,['/api/v1/log/entries','/api/v1/log/entries/'+meta['uuid']])
    def test_set_tamper(self):
        uid,e=decode(self.h.anchor); e['integratedTime']+=1
        with self.assertRaises(Denied):self.h.proofs.verify(checkpoint(self.k),encode_entry(uid,e))
    def test_wrong_publisher(self):
        wrong=ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(Denied):RekorV1('https://fixture.example',self.log.descriptor,wrong)
    def test_registry_key_overlap(self):
        cfg=sign(self.keys['root'],'root','v03_trust',{**self.cfg['payload'],'external':digest(self.local)})
        with self.assertRaises(Denied):TransparencyKernel(self.k,self.local,self.root,self.policy,self.w.handle,self.local,cfg,self.remote.handle)

if __name__=='__main__':unittest.main()
