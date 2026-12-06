"""Disposable Linux integration demo. Root provisions identities, then services run under distinct UIDs.
Never deploy these transient software keys or UID assignments to production.
"""
import os, sys, json, shutil, subprocess, tempfile, time, uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from .kernel import ROLES, INVARIANTS, PERMISSIONS, canonical, sign, pub, digest, blob_digest, verify, Denied, need
from .demo import SPEC, ARTIFACT, CHECKS, baseline
from .services import measure_environment
from .hardened import Witness
from .transport import call

UID={'generator':65534,'verifier':65533,'kernel':65532,'witness':65531,'approver':65530,'deployer':65529,'runtime':65528,'specifier':65527}

def provision(root,isolated=False):
    root.chmod(0o755)
    keys={r:Ed25519PrivateKey.generate() for r in ROLES|{'root','witness'}}
    p={'version':'0.1','domain':'gie-v02-'+uuid.uuid4().hex,'invariants':INVARIANTS,'permissions':PERMISSIONS,'principals':{r:pub(keys[r]) for r in ROLES},'initial_spec':digest(SPEC),'verification_baseline':baseline(),'environment':digest(measure_environment()),'required_checks':CHECKS,'ttl_seconds':300}
    policy=sign(keys['root'],'root','constitution',p)
    config=sign(keys['root'],'root','v02_trust',{'version':'0.2','domain':p['domain'],'policy':digest(policy),'witness_public':pub(keys['witness'])})
    for name,obj in [('constitution.json',policy),('trust.json',config),('root-public.json',{'public':pub(keys['root'])})]:
        (root/name).write_bytes(canonical(obj)); (root/name).chmod(0o444)
    (root/'sockets').mkdir(mode=0o755)
    for role in ROLES|{'witness'}:
        d=root/role; d.mkdir(mode=0o700)
        f=d/'key'; f.write_bytes(keys[role].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())); f.chmod(0o400)
        if role=='witness': Witness.provision(d/'db'); (d/'db').chmod(0o600)
        if role in ('kernel','verifier','witness'):
            s=root/'sockets'/role; s.mkdir(mode=0o755)
            if isolated: os.chown(s,UID[role],UID[role])
        if isolated:
            for path in d.iterdir(): os.chown(path,UID[role],UID[role])
            os.chown(d,UID[role],UID[role])
    # Root private key never written; drop all bootstrap key references before services run.
    del keys
    return policy,config

class Demo:
    def __init__(self,root,isolated=False):
        self.root=root; self.isolated=isolated; self.ps={}
        shutil.copytree(Path(__file__).parent,root/'gie',ignore=shutil.ignore_patterns('__pycache__'))
        self.policy,self.config=provision(root,isolated); self.domain=self.policy['payload']['domain']
    def run_args(self,role):
        return {'user':UID[role],'group':UID[role],'extra_groups':[]} if self.isolated else {}
    def start(self,role,genesis=False):
        sock=self.root/'sockets'/role/'rpc'; sock.unlink(missing_ok=True)
        log=(self.root/(role+'.log')).open('ab')
        p=subprocess.Popen([sys.executable,'-m','gie.services',role,str(self.root)]+(['--genesis'] if genesis else []),cwd=self.root,env={'PATH':os.defpath,'PYTHONDONTWRITEBYTECODE':'1'},stdout=log,stderr=log,**self.run_args(role)); log.close(); self.ps[role]=p
        for _ in range(200):
            if p.poll() is not None: raise RuntimeError(role+' failed to start: '+(self.root/(role+'.log')).read_text()[-1000:])
            if sock.exists(): return
            time.sleep(.025)
        raise RuntimeError(role+' startup timed out')
    def stop(self,role):
        p=self.ps.pop(role,None)
        if p and p.poll() is None: p.terminate(); p.wait(timeout=10)
    def close(self):
        for role in list(self.ps): self.stop(role)
    def rpc(self,role,request): return call(self.root/'sockets'/role/'rpc',request)
    def kernel(self,op,**args): return self.rpc('kernel',{'op':op,'args':args})
    def signed(self,role,kind,payload):
        # Clients sign in a distinct process with that role's key.
        out=subprocess.run([sys.executable,'-m','gie.demo_v02','sign',str(self.root),role,kind],input=canonical(payload),capture_output=True,check=True,cwd=self.root,env={'PATH':os.defpath,'PYTHONDONTWRITEBYTECODE':'1'},**self.run_args(role))
        return json.loads(out.stdout)
    def register(self,artifact=ARTIFACT): return self.kernel('register',request=self.signed('generator','register',{'domain':self.domain,'artifact':blob_digest(artifact),'request_id':uuid.uuid4().hex}))
    def get_veb(self,challenge,artifact=ARTIFACT): return self.rpc('verifier',{'challenge':challenge,'artifact_hex':artifact.hex(),'specification':SPEC})
    def approve(self,d): return self.kernel('authorize',decision=d,approval=self.signed('approver','approval',{'domain':self.domain,'decision':digest(d),'accepted_risks':d['payload']['residual_risks']}))
    def query(self,c):
        nonce=uuid.uuid4().hex; q=self.signed('generator','query',{'domain':self.domain,'candidate':c['payload']['candidate'],'nonce':nonce})
        r=verify(self.kernel('query',request=q),'kernel',self.policy['payload']['principals']['kernel'],'query_result'); need(r['nonce']==nonce,'query nonce mismatch'); return r['state']


def main():
    isolated='--isolated' in sys.argv
    if isolated and (not sys.platform.startswith('linux') or os.geteuid()!=0): raise SystemExit('isolated demo requires Linux root in a disposable environment')
    with tempfile.TemporaryDirectory(prefix='gie-v02-') as tmp:
        d=Demo(Path(tmp),isolated)
        try:
            for role in ('witness','verifier','kernel'): d.start(role,role=='kernel')
            print('Services started:', 'distinct Linux UIDs' if isolated else 'distinct processes, same UID (not an access boundary)')
            c=d.register(); v=d.get_veb(c); dec=d.kernel('submit',veb=v); a=d.approve(dec)
            req=d.signed('deployer','deploy',{'domain':d.domain,'authorization':digest(a),'artifact':blob_digest(ARTIFACT)})
            receipt=d.kernel('consume',authorization=a,request=req,artifact_hex=ARTIFACT.hex()); print('Witnessed release:',digest(receipt),d.query(c)['state'])
            d.stop('kernel'); d.start('kernel'); print('Restart with matching witness:',d.query(c)['state'])
            bad=canonical({'requests_per_minute':1000,'require_auth':False}); bc=d.register(bad)
            try: d.kernel('submit',veb=d.get_veb(bc,bad)); raise RuntimeError('bad candidate accepted')
            except Denied: print('Bad candidate: DENIED')
            outcome=d.signed('runtime','outcome',{'domain':d.domain,'candidate':c['payload']['candidate'],'artifact':blob_digest(ARTIFACT),'outcome':'mismatch','evidence_digest':digest({'target':99,'observed':90})})
            print('Runtime outcome:',d.kernel('outcome',report=outcome))
            if isolated:
                out=subprocess.run([sys.executable,'-m','gie.demo_v02','probe',tmp],cwd=tmp,env={'PATH':os.defpath,'PYTHONDONTWRITEBYTECODE':'1'},capture_output=True,text=True,check=True,**d.run_args('generator')); print(out.stdout,end='')
            d.stop('witness')
            try: d.register(); raise RuntimeError('witness outage accepted')
            except Denied: print('Witness outage: DENIED; kernel halted')
        finally: d.close()

if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='sign':
        _,_,root,role,kind=sys.argv; key=Ed25519PrivateKey.from_private_bytes((Path(root)/role/'key').read_bytes()); print(canonical(sign(key,role,kind,json.load(sys.stdin))).decode())
    elif len(sys.argv)>1 and sys.argv[1]=='probe':
        root=Path(sys.argv[2]);
        for p,m in [('verifier/key','rb'),('kernel/key','rb'),('witness/key','rb'),('kernel/db','rb'),('witness/db','rb'),('constitution.json','ab'),('gie/services.py','ab')]:
            try:
                with (root/p).open(m): pass
            except PermissionError: print('Generator DENIED:',p)
            else: raise RuntimeError('unexpected access: '+p)
    else: main()
