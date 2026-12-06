"""Root-run Linux demonstration of filesystem/process identity separation.
Only trusted worker code executes; do not use as a sandbox for hostile programs.
"""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from .kernel import canonical, Denied
from .demo import bootstrap, register, evidence, approve, deploy_request, ARTIFACT

GEN_UID=65534
VER_UID=65533

def worker(base):
    from types import SimpleNamespace
    root=Path(base)
    p=json.loads((root/'policy.json').read_text())['payload']
    ch=json.loads((root/'challenge.json').read_text())
    key=Ed25519PrivateKey.from_private_bytes((root/'verifier'/'key').read_bytes())
    v= evidence(SimpleNamespace(p=p),{'verifier':key},ch,(root/'artifact.json').read_bytes(),json.loads((root/'spec.json').read_text()))
    print(canonical(v).decode())

def probe(base):
    root=Path(base)
    for path, mode in [('verifier/key','rb'),('governance/db','rb'),('policy.json','ab'),('gie/demo.py','ab')]:
        try:
            with (root/path).open(mode): pass
        except PermissionError: print('DENIED',path)
        else: raise RuntimeError('unexpected access: '+path)

def main():
    if not sys.platform.startswith('linux') or os.geteuid()!=0:
        raise SystemExit('Linux root required for changing subprocess UIDs. No isolation test performed.')
    from .demo import SPEC
    with tempfile.TemporaryDirectory(prefix='gie-isolation-') as tmp:
        root=Path(tmp); root.chmod(0o755)
        shutil.copytree(Path(__file__).parent,root/'gie',ignore=shutil.ignore_patterns('__pycache__'))
        for directory in (root/'governance',root/'verifier'): directory.mkdir(mode=0o700)
        os.chown(root/'verifier',VER_UID,VER_UID)
        k,keys,policy=bootstrap(root/'governance'/'db')
        c=register(k,keys)
        for name,obj in [('policy.json',policy),('challenge.json',c),('spec.json',SPEC)]: (root/name).write_bytes(canonical(obj)); (root/name).chmod(0o644)
        (root/'artifact.json').write_bytes(ARTIFACT); (root/'artifact.json').chmod(0o644)
        keypath=root/'verifier'/'key'; keypath.write_bytes(keys['verifier'].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())); keypath.chmod(0o400); os.chown(keypath,VER_UID,VER_UID)
        def run(mode,uid):
            return subprocess.run([sys.executable,'-m','gie.isolation',mode,tmp],cwd=tmp,env={'PATH':os.defpath,'PYTHONDONTWRITEBYTECODE':'1'},user=uid,group=uid,extra_groups=[],capture_output=True,text=True,check=True).stdout
        print('Generator filesystem probes:'); print(run('probe',GEN_UID),end='')
        v=json.loads(run('worker',VER_UID)); d=k.submit_candidate(v); a=k.authorize_deployment(d,approve(k,keys,d)); k.consume_authorization(a,deploy_request(k,keys,a),ARTIFACT)
        print('Verifier subprocess signature accepted; release state:',k.query_state(c['payload']['candidate'])['state'])
        k.db.close()
        print('UID separation demonstrated; no malicious-code sandbox, network isolation or hardware key protection.')

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='worker': worker(sys.argv[2])
    elif len(sys.argv)==3 and sys.argv[1]=='probe': probe(sys.argv[2])
    else: main()
