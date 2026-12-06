import copy, tempfile, unittest
from pathlib import Path
from gie.kernel import *
from gie.demo import *

class AdversarialTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)/'db'; self.t=1000
        self.k,self.keys,self.constitution=bootstrap(self.path,lambda:self.t)
        self.c=register(self.k,self.keys); self.cid=self.c['payload']['candidate']
        self.v=evidence(self.k,self.keys,self.c)
    def tearDown(self): self.k.db.close(); self.tmp.cleanup()
    def mutate(self,fn):
        v=copy.deepcopy(self.v['payload']); fn(v); return sign(self.keys['verifier'],'verifier','veb',v)
    def decision(self): return self.k.submit_candidate(self.v)
    def authorization(self):
        d=self.decision(); return self.k.authorize_deployment(d,approve(self.k,self.keys,d))
    def test_valid_flow(self):
        a=self.authorization(); self.k.consume_authorization(a,deploy_request(self.k,self.keys,a),ARTIFACT); self.assertEqual(self.k.query_state(self.cid)['state'],'CONSUMED'); self.k.verify_log()
    def test_generator_forges_verifier(self):
        with self.assertRaises(Denied): self.k.submit_candidate(sign(self.keys['generator'],'verifier','veb',self.v['payload']))
    def test_fabricated_evidence(self):
        v=copy.deepcopy(self.v); v['payload']['evidence_digest']=digest('forged')
        with self.assertRaises(Denied): self.k.submit_candidate(v)
    def test_test_deletion(self):
        with self.assertRaises(Denied): self.k.submit_candidate(self.mutate(lambda v:v['checks'].pop('authentication')))
    def test_changed_suite(self):
        with self.assertRaises(Denied): self.k.submit_candidate(self.mutate(lambda v:v.update(observed_baseline=digest('weakened'))))
    def test_failed_check(self):
        with self.assertRaises(Denied): self.k.submit_candidate(self.mutate(lambda v:v['checks'].update(authentication='failed')))
    def test_indeterminate_check(self):
        with self.assertRaises(Denied): self.k.submit_candidate(self.mutate(lambda v:v['checks'].update(authentication='unknown')))
    def test_wrong_environment(self):
        with self.assertRaises(Denied): self.k.submit_candidate(self.mutate(lambda v:v.update(observed_environment=digest('other'))))
    def test_wrong_spec(self):
        with self.assertRaises(Denied): self.k.submit_candidate(self.mutate(lambda v:v.update(observed_spec=digest('other'))))
    def test_verification_replay(self):
        self.decision()
        with self.assertRaises(Denied): self.decision()
    def test_stale_evidence(self):
        self.t+=300
        with self.assertRaises(Denied): self.decision()
    def test_self_approval(self):
        d=self.decision(); a=approve(self.k,self.keys,d); a=sign(self.keys['generator'],'approver','approval',a['payload'])
        with self.assertRaises(Denied): self.k.authorize_deployment(d,a)
    def test_unaccepted_risk(self):
        v=evidence(self.k,self.keys,self.c,risks=['latency']); d=self.k.submit_candidate(v); a=approve(self.k,self.keys,d); a['payload']['accepted_risks']=[]; a=sign(self.keys['approver'],'approver','approval',a['payload'])
        with self.assertRaises(Denied): self.k.authorize_deployment(d,a)
    def test_postapproval_substitution(self):
        a=self.authorization()
        with self.assertRaises(Denied): self.k.consume_authorization(a,deploy_request(self.k,self.keys,a),b'changed')
        self.assertEqual(self.k.query_state(self.cid)['state'],'AUTHORIZED')
    def test_deployment_replay(self):
        a=self.authorization(); q=deploy_request(self.k,self.keys,a); self.k.consume_authorization(a,q,ARTIFACT)
        with self.assertRaises(Denied): self.k.consume_authorization(a,q,ARTIFACT)
    def test_wrong_deployer(self):
        a=self.authorization(); q=deploy_request(self.k,self.keys,a); q=sign(self.keys['generator'],'deployer','deploy',q['payload'])
        with self.assertRaises(Denied): self.k.consume_authorization(a,q,ARTIFACT)
    def test_expired_authorization(self):
        a=self.authorization(); self.t+=300
        with self.assertRaises(Denied): self.k.consume_authorization(a,deploy_request(self.k,self.keys,a),ARTIFACT)
    def spec_proposal(self):
        return {'domain':self.k.p['domain'],'old_spec':digest(SPEC),'new_spec':digest({**SPEC,'max_limit':80}),'epoch':0,'justification':'revise domain hypothesis'}
    def test_generator_changes_spec(self):
        with self.assertRaises(Denied): self.k.propose_spec_change(sign(self.keys['generator'],'specifier','spec_proposal',self.spec_proposal()))
    def test_spec_revision_invalidates_authorization(self):
        a=self.authorization(); cid=self.k.propose_spec_change(sign(self.keys['specifier'],'specifier','spec_proposal',self.spec_proposal())); self.k.approve_spec_change(sign(self.keys['approver'],'approver','spec_approval',{'domain':self.k.p['domain'],'proposal':cid,'epoch':0}))
        with self.assertRaises(Denied): self.k.consume_authorization(a,deploy_request(self.k,self.keys,a),ARTIFACT)
    def test_specifier_cannot_activate(self):
        cid=self.k.propose_spec_change(sign(self.keys['specifier'],'specifier','spec_proposal',self.spec_proposal()))
        with self.assertRaises(Denied): self.k.approve_spec_change(sign(self.keys['specifier'],'approver','spec_approval',{'domain':self.k.p['domain'],'proposal':cid,'epoch':0}))
    def test_spec_and_suite_joint_change(self):
        p=self.spec_proposal(); p['verification_baseline']=digest('new')
        with self.assertRaises(Denied): self.k.propose_spec_change(sign(self.keys['specifier'],'specifier','spec_proposal',p))
    def test_policy_tampering(self):
        p=copy.deepcopy(self.constitution); p['payload']['required_checks']=['schema']
        with self.assertRaises(Denied): Kernel(self.path,p,pub(self.keys['root']),self.keys['kernel'])
    def test_signed_policy_replacement(self):
        p=copy.deepcopy(self.constitution['payload']); p['required_checks']=['schema']
        with self.assertRaises(Denied): Kernel(self.path,sign(self.keys['root'],'root','constitution',p),pub(self.keys['root']),self.keys['kernel'])
    def test_duplicate_authority_key(self):
        p=copy.deepcopy(self.constitution['payload']); p['principals']['approver']=p['principals']['generator']
        with self.assertRaises(Denied): Kernel(self.path,sign(self.keys['root'],'root','constitution',p),pub(self.keys['root']),self.keys['kernel'])
    def test_runtime_mismatch(self):
        a=self.authorization(); self.k.consume_authorization(a,deploy_request(self.k,self.keys,a),ARTIFACT)
        p={'domain':self.k.p['domain'],'candidate':self.cid,'artifact':blob_digest(ARTIFACT),'outcome':'mismatch','evidence_digest':digest('outcome')}
        with self.assertRaises(Denied): self.k.report_outcome(sign(self.keys['generator'],'runtime','outcome',p))
        self.assertEqual(self.k.report_outcome(sign(self.keys['runtime'],'runtime','outcome',p)),'CONTAINMENT_REQUIRED')
    def test_log_tamper(self):
        self.k.db.execute("UPDATE log SET event='{}' WHERE seq=1")
        with self.assertRaises(Denied): self.k.verify_log()
    def test_log_truncation_with_external_checkpoint(self):
        checkpoint=self.k.checkpoint(); self.k.db.execute('DELETE FROM log WHERE seq=(SELECT MAX(seq) FROM log)')
        with self.assertRaises(Denied): self.k.verify_checkpoint(checkpoint)
    def test_bad_artifact_actual_checks(self):
        bad=canonical({'requests_per_minute':1000,'require_auth':False}); c=register(self.k,self.keys,bad)
        with self.assertRaises(Denied): self.k.submit_candidate(evidence(self.k,self.keys,c,bad))
    def test_denial_does_not_advance(self):
        with self.assertRaises(Denied): self.k.submit_candidate({})
        self.assertEqual(self.k.query_state(self.cid)['state'],'REGISTERED'); self.k.verify_log()
    def test_persistent_replay(self):
        self.decision(); self.k.db.close(); self.k=Kernel(self.path,self.constitution,pub(self.keys['root']),self.keys['kernel'],lambda:self.t)
        with self.assertRaises(Denied): self.decision()

if __name__=='__main__': unittest.main()
