"""Service entry points; each role reads only its own private key."""
import json, sys, os, hashlib
from pathlib import Path
import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .kernel import Kernel, sign, verify, need, exact, pub, digest, blob_digest, canonical
from .demo import evaluate, baseline, CHECKS, unique_pairs
from .hardened import Witness, WitnessedKernel, trust_config
from .transport import serve, call


def measure_environment():
    # Measured files, not a measured boot or a complete image/supply-chain attestation.
    sources={n:blob_digest((Path(__file__).parent/n).read_bytes()) for n in ['kernel.py','demo.py','services.py','transport.py','hardened.py']}
    return {'mode':'declarative-verifier-v0.2','source_files':sources,'python_executable':blob_digest(Path(sys.executable).resolve().read_bytes()),'python_version':sys.version,'cryptography_version':cryptography.__version__}


def verifier_handler(key,constitution,root_public,config):
    p=verify(constitution,'root',root_public,'constitution'); trust_config(config,root_public,constitution)
    need(pub(key)==p['principals']['verifier'],'verifier key mismatch')
    need(digest(measure_environment())==p['environment'] and baseline()==p['verification_baseline'],'verifier startup measurement mismatch')
    def handle(r):
        exact(r,'challenge artifact_hex specification')
        c=verify(r['challenge'],'kernel',p['principals']['kernel'],'challenge')
        exact(c,'candidate domain artifact spec epoch policy verification_baseline environment expires')
        import time
        need(c['domain']==p['domain'] and c['policy']==digest(constitution) and c['verification_baseline']==p['verification_baseline'] and c['environment']==p['environment'] and type(c['expires']) is int and time.time()<c['expires'],'challenge invalid or expired')
        artifact=bytes.fromhex(r['artifact_hex']); spec=r['specification']; exact(spec,'id intent min_limit max_limit require_auth')
        need(type(spec['min_limit']) is int and type(spec['max_limit']) is int and spec['min_limit']<=spec['max_limit'] and type(spec['require_auth']) is bool,'invalid spec')
        observed={'observed_artifact':blob_digest(artifact),'observed_spec':digest(spec),'observed_baseline':baseline(),'observed_environment':digest(measure_environment())}
        need([observed[x] for x in observed]==[c['artifact'],c['spec'],c['verification_baseline'],c['environment']],'measured inputs do not match challenge')
        checks=evaluate(artifact,spec); report={'checks':checks,**observed}
        return sign(key,'verifier','veb',{'challenge':r['challenge'],**observed,'checks':checks,'evidence_digest':digest(report),'residual_risks':['Runtime availability impact unmeasured']})
    return handle


def main():
    role,root_arg,*flags=sys.argv[1:]; root=Path(root_arg); os.umask(0o077)
    need(role in ('kernel','verifier','witness'),'unknown service role')
    def load(name): return json.loads((root/name).read_bytes(),object_pairs_hook=unique_pairs)
    constitution=load('constitution.json'); config=load('trust.json'); root_public=load('root-public.json')['public']
    key=Ed25519PrivateKey.from_private_bytes((root/role/'key').read_bytes())
    if role=='witness':
        w=Witness(root/role/'db',key,constitution,root_public,config); handler=w.handle
    elif role=='verifier': handler=verifier_handler(key,constitution,root_public,config)
    else:
        # Never create a new DB on an ordinary restart.
        need((root/role/'db').exists() or flags==['--genesis'],'missing kernel DB')
        k=Kernel(root/role/'db',constitution,root_public,key)
        wk=WitnessedKernel(k,config,root_public,constitution,lambda req:call(root/'sockets'/'witness'/ 'rpc',req),allow_genesis=flags==['--genesis']); handler=wk.handle
    serve(root/'sockets'/role/'rpc',handler)

if __name__=='__main__': main()
