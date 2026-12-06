"""Demonstration only: keys coexist in a local process, not a security boundary."""
import json, tempfile, uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .kernel import (Kernel, INVARIANTS, PERMISSIONS, ROLES, sign, pub, digest, blob_digest, canonical, verify, Denied)

SPEC={'id':'rate-limit-v1','intent':'protect upstream service while retaining availability','min_limit':1,'max_limit':100,'require_auth':True}
# Fixed verification logic, versioned with its source bytes.
CHECKS=['schema','rate_bounds','authentication']
ENV={'mode':'local-declarative-verifier','version':1,'python':'3.10+'}
ARTIFACT=canonical({'requests_per_minute':60,'require_auth':True})

def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate JSON key')
        out[k]=v
    return out

def evaluate(artifact,spec):
    try: cfg=json.loads(artifact,object_pairs_hook=unique_pairs)
    except (ValueError,UnicodeError): cfg=None
    schema=type(cfg) is dict and set(cfg)=={'requests_per_minute','require_auth'} and type(cfg['requests_per_minute']) is int and type(cfg['require_auth']) is bool
    return {'schema':'passed' if schema else 'failed', 'rate_bounds':'passed' if schema and spec['min_limit']<=cfg['requests_per_minute']<=spec['max_limit'] else 'failed','authentication':'passed' if schema and cfg['require_auth'] is spec['require_auth'] else 'failed'}

def baseline(): return blob_digest(Path(__file__).read_bytes())

def bootstrap(path,clock=None):
    keys={r:Ed25519PrivateKey.generate() for r in ROLES|{'root'}}
    p={'version':'0.1','domain':'gie-demo-'+uuid.uuid4().hex,'invariants':INVARIANTS,'permissions':PERMISSIONS,'principals':{r:pub(keys[r]) for r in ROLES},'initial_spec':digest(SPEC),'verification_baseline':baseline(),'environment':digest(ENV),'required_checks':CHECKS,'ttl_seconds':300}
    constitution=sign(keys['root'],'root','constitution',p)
    k=Kernel(path,constitution,pub(keys['root']),keys['kernel'],clock)
    return k,keys,constitution

def register(k,keys,artifact=ARTIFACT):
    return k.register_candidate(sign(keys['generator'],'generator','register',{'domain':k.p['domain'],'artifact':blob_digest(artifact),'request_id':uuid.uuid4().hex}))

def evidence(k,keys,challenge,artifact=ARTIFACT,spec=SPEC,risks=None):
    # In production this function runs in a different trust domain. It observes its
    # inputs rather than copying claimed hashes from the challenge.
    verify(challenge,'kernel',k.p['principals']['kernel'],'challenge')
    checks=evaluate(artifact,spec)
    report={'checks':checks,'artifact':blob_digest(artifact),'spec':digest(spec)}
    v={'challenge':challenge,'observed_artifact':blob_digest(artifact),'observed_spec':digest(spec),'observed_baseline':baseline(),'observed_environment':digest(ENV),'checks':checks,'evidence_digest':digest(report),'residual_risks':risks if risks is not None else []}
    return sign(keys['verifier'],'verifier','veb',v)

def approve(k,keys,decision):
    return sign(keys['approver'],'approver','approval',{'domain':k.p['domain'],'decision':digest(decision),'accepted_risks':decision['payload']['residual_risks']})

def deploy_request(k,keys,auth,artifact=ARTIFACT):
    return sign(keys['deployer'],'deployer','deploy',{'domain':k.p['domain'],'authorization':digest(auth),'artifact':blob_digest(artifact)})

def main():
    with tempfile.TemporaryDirectory() as directory:
        k,keys,constitution=bootstrap(Path(directory)/'governance.sqlite')
        c=register(k,keys); v=evidence(k,keys,c,risks=['User availability impact unmeasured'])
        d=k.submit_candidate(v); a=k.authorize_deployment(d,approve(k,keys,d))
        receipt=k.consume_authorization(a,deploy_request(k,keys,a),ARTIFACT)
        print('Valid candidate:',k.query_state(c['payload']['candidate'])['state'])
        print('Release receipt:',digest(receipt))
        bad=canonical({'requests_per_minute':1000,'require_auth':False}); bc=register(k,keys,bad)
        try: k.submit_candidate(evidence(k,keys,bc,bad))
        except Denied as e: print('Invalid candidate: DENIED -',e)
        outcome=sign(keys['runtime'],'runtime','outcome',{'domain':k.p['domain'],'candidate':c['payload']['candidate'],'artifact':blob_digest(ARTIFACT),'outcome':'mismatch','evidence_digest':digest({'availability_target_pct':99,'observed_pct':90})})
        print('Runtime outcome:',k.report_outcome(outcome)); print('Audit head:',k.verify_log())
        print('Demo only: no real deployment or OS isolation.')

if __name__=='__main__': main()
