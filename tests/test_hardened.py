import copy, tempfile, unittest, uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gie.kernel import *
from gie.demo import *
from gie.hardened import Witness, WitnessedKernel, checkpoint, extension, trust_config
from gie.services import verifier_handler, measure_environment
from gie.transport import read_message
import io

class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)
        self.k,self.keys,self.policy=bootstrap(self.path/'kernel.db'); self.keys['witness']=Ed25519PrivateKey.generate()
        self.root=pub(self.keys['root']); self.cfg=sign(self.keys['root'],'root','v02_trust',{'version':'0.2','domain':self.k.p['domain'],'policy':self.k.policy_hash,'witness_public':pub(self.keys['witness'])})
        Witness.provision(self.path/'witness.db'); self.w=Witness(self.path/'witness.db',self.keys['witness'],self.policy,self.root,self.cfg)
        self.h=self.wrap(True)
    def tearDown(self): self.k.db.close(); self.w.db.close(); self.tmp.cleanup()
    def wrap(self,genesis=False,call=None): return WitnessedKernel(self.k,self.cfg,self.root,self.policy,call or self.w.handle,allow_genesis=genesis)
    def rpc(self,op,**args): return self.h.handle({'op':op,'args':args})
    def reg(self): return self.rpc('register',request=sign(self.keys['generator'],'generator','register',{'domain':self.k.p['domain'],'artifact':blob_digest(ARTIFACT),'request_id':uuid.uuid4().hex}))
    def test_genesis_witnessed(self): self.assertEqual(self.w.latest(),checkpoint(self.k))
    def test_complete_witnessed_flow(self):
        c=self.reg(); v=evidence(self.k,self.keys,c); d=self.rpc('submit',veb=v); a=self.rpc('authorize',decision=d,approval=approve(self.k,self.keys,d)); self.rpc('consume',authorization=a,request=deploy_request(self.k,self.keys,a),artifact_hex=ARTIFACT.hex()); self.assertEqual(self.k.query_state(c['payload']['candidate'])['state'],'CONSUMED'); self.assertEqual(self.w.latest(),checkpoint(self.k))
    def test_restart_exact(self): self.reg(); self.assertEqual(self.wrap().last,self.w.latest())
    def test_restart_truncated_log(self):
        self.reg(); self.k.db.execute('DELETE FROM log WHERE seq=2')
        with self.assertRaises(Denied): self.wrap()
    def test_restart_live_state_tamper(self):
        self.reg(); self.k.db.execute("UPDATE candidates SET state='CONSUMED'")
        with self.assertRaises(Denied): self.wrap()
    def test_live_tamper_halts(self):
        self.reg(); self.k.db.execute('UPDATE meta SET epoch=99')
        with self.assertRaises(Denied): self.reg()
        self.assertTrue(self.h.halted)
    def test_archive_tamper(self):
        self.reg(); self.k.db.execute("UPDATE objects SET envelope='{}'")
        with self.assertRaises(Denied): self.wrap()
    def test_unwitnessed_suffix_halts_restart(self):
        register(self.k,self.keys)
        with self.assertRaises(Denied): self.wrap()
    def test_witness_outage_before_commit(self):
        def offline(req): raise OSError('offline')
        self.h.call=offline
        with self.assertRaises(Denied): self.reg()
        self.assertEqual(self.k.db.execute('SELECT count(*) FROM candidates').fetchone()[0],0); self.assertTrue(self.h.halted)
    def test_witness_outage_after_commit(self):
        def offline(req):
            if req['payload']['op']=='append': raise OSError('offline')
            return self.w.handle(req)
        self.h.call=offline
        with self.assertRaises(Denied): self.reg()
        self.assertTrue(self.h.halted)
        with self.assertRaises(Denied): self.wrap()
    def test_no_release_on_witness_failure_at_consumption(self):
        c=self.reg(); d=self.rpc('submit',veb=evidence(self.k,self.keys,c)); a=self.rpc('authorize',decision=d,approval=approve(self.k,self.keys,d))
        def offline(req):
            if req['payload']['op']=='append': raise OSError('offline')
            return self.w.handle(req)
        self.h.call=offline
        with self.assertRaises(Denied): self.rpc('consume',authorization=a,request=deploy_request(self.k,self.keys,a),artifact_hex=ARTIFACT.hex())
        self.assertTrue(self.h.halted)
        with self.assertRaises(Denied): self.wrap()
    def test_abstract_model_and_concrete_happy_trace(self):
        from gie.model import State, transitions, explore
        s=State()
        def step(label):
            nonlocal s
            s=dict(transitions(s))[label]
        c=self.reg(); step('register'); step('witness_ack'); self.assertEqual(s.phase,self.k.query_state(c['payload']['candidate'])['state'])
        d=self.rpc('submit',veb=evidence(self.k,self.keys,c)); step('verify_valid'); step('witness_ack'); self.assertEqual(s.phase,self.k.query_state(c['payload']['candidate'])['state'])
        a=self.rpc('authorize',decision=d,approval=approve(self.k,self.keys,d)); step('approve_independent'); step('witness_ack'); self.assertEqual(s.phase,self.k.query_state(c['payload']['candidate'])['state'])
        self.rpc('consume',authorization=a,request=deploy_request(self.k,self.keys,a),artifact_hex=ARTIFACT.hex()); step('consume_exact'); step('witness_ack'); self.assertEqual(s.phase,self.k.query_state(c['payload']['candidate'])['state']); self.assertTrue(s.release); self.assertGreater(explore()[0],1)
    def test_lost_ack_safe_restart(self):
        def lost(req):
            receipt=self.w.handle(req)
            if req['payload']['op']=='append': raise OSError('lost ack')
            return receipt
        self.h.call=lost
        with self.assertRaises(Denied): self.reg()
        self.assertTrue(self.h.halted); self.assertEqual(self.wrap().last,self.w.latest())
    def test_replayed_witness_receipt(self):
        r=self.w.handle(sign(self.keys['kernel'],'kernel','witness_request',{'domain':self.k.p['domain'],'policy':self.k.policy_hash,'nonce':'a'*64,'op':'status','checkpoint':None,'entries':[]}))
        self.h.call=lambda _:r
        with self.assertRaises(Denied): self.reg()
    def test_forged_witness_receipt(self):
        def fake(req):
            r=self.w.handle(req); return sign(self.keys['generator'],'witness','witness_receipt',r['payload'])
        self.h.call=fake
        with self.assertRaises(Denied): self.reg()
    def test_fork_rejected(self):
        self.reg(); c=self.w.latest(); req=sign(self.keys['kernel'],'kernel','witness_request',{'domain':self.k.p['domain'],'policy':self.k.policy_hash,'nonce':'b'*64,'op':'append','checkpoint':c,'entries':extension(self.k,0)})
        with self.assertRaises(Denied): self.w.handle(req)
    def test_generator_cannot_publish(self):
        req=sign(self.keys['generator'],'kernel','witness_request',{'domain':self.k.p['domain'],'policy':self.k.policy_hash,'nonce':'b'*64,'op':'status','checkpoint':None,'entries':[]})
        with self.assertRaises(Denied): self.w.handle(req)
    def test_denial_is_witnessed(self):
        with self.assertRaises(Denied): self.rpc('submit',veb={})
        self.assertEqual(self.w.latest(),checkpoint(self.k)); self.assertEqual(self.w.latest()['payload']['seq'],2)
    def test_trust_config_tamper(self):
        cfg=copy.deepcopy(self.cfg); cfg['payload']['witness_public']=pub(self.keys['generator'])
        with self.assertRaises(Denied): trust_config(cfg,self.root,self.policy)
    def test_witness_key_overlap(self):
        p={**self.cfg['payload'],'witness_public':pub(self.keys['generator'])}
        with self.assertRaises(Denied): trust_config(sign(self.keys['root'],'root','v02_trust',p),self.root,self.policy)
    def test_missing_witness_db(self):
        with self.assertRaises(sqlite3.OperationalError): Witness(self.path/'absent',self.keys['witness'],self.policy,self.root,self.cfg)
    def test_no_genesis_without_flag(self):
        self.w.db.execute('DELETE FROM checkpoints')
        with self.assertRaises(Denied): self.wrap()
    def test_rpc_not_arbitrary_dispatch(self):
        with self.assertRaises(Denied): self.rpc('checkpoint')
    def test_query_requires_signature(self):
        with self.assertRaises(Denied): self.rpc('query',request={})
    def test_duplicate_json_rejected(self):
        with self.assertRaises(ValueError): read_message(io.BytesIO(b'{"a":1,"a":2}\n'))
    def test_verifier_measures_inputs(self):
        # Provision a new domain with measured environment rather than legacy descriptor.
        p={**self.policy['payload'],'environment':digest(measure_environment())}; policy=sign(self.keys['root'],'root','constitution',p)
        cfg=sign(self.keys['root'],'root','v02_trust',{**self.cfg['payload'],'policy':digest(policy)})
        k=Kernel(self.path/'measured.db',policy,self.root,self.keys['kernel']); self.addCleanup(k.db.close)
        handler=verifier_handler(self.keys['verifier'],policy,self.root,cfg); c=register(k,self.keys)
        req={'challenge':c,'artifact_hex':ARTIFACT.hex(),'specification':SPEC}; v=handler(req); self.assertEqual(k.submit_candidate(v)['payload']['verdict'],'eligible')
        with self.assertRaises(Denied): handler({**req,'artifact_hex':b'other'.hex()})
        with self.assertRaises(Denied): handler({**req,'specification':{**SPEC,'max_limit':1000}})
    def test_verifier_wrong_measurement(self):
        with self.assertRaises(Denied): verifier_handler(self.keys['verifier'],self.policy,self.root,self.cfg)

if __name__=='__main__': unittest.main()
