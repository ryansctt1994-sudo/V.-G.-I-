"""Rekor v1 hashedrekord adapter, restricted to pinned ECDSA P-256 keys.
No key discovery, no search-index completeness assumption, no live upload by default.
"""
import base64, hashlib, json, re, time, urllib.request, urllib.error
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .kernel import canonical, need, exact, Denied
from .demo import unique_pairs


def b64(b): return base64.b64encode(b).decode('ascii')
def un64(s): return base64.b64decode(s, validate=True)
def sha(b): return hashlib.sha256(b).digest()
def leaf(b): return sha(b'\x00'+b)
def node(a,b): return sha(b'\x01'+a+b)
def pem(key): return key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode('ascii')
def der(key): return key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
def load_pem(s):
    k=serialization.load_pem_public_key(s.encode('ascii'))
    need(isinstance(k,ec.EllipticCurvePublicKey) and isinstance(k.curve,ec.SECP256R1),'P-256 key required'); return k

def hexhash(s):
    need(type(s) is str and re.fullmatch('[0-9a-f]{64}',s) is not None,'invalid hash'); return bytes.fromhex(s)

def merkle_root(body,index,size,path):
    """RFC 6962 inclusion proof (leaf index is shard-local, not global)."""
    need(type(index) is int and type(size) is int and 0<=index<size<2**63,'invalid leaf coordinates')
    need(type(path) is list and len(path)<=63,'invalid proof path')
    fn,sn=index,size-1; r=leaf(body)
    for h in path:
        p=hexhash(h); need(sn!=0,'excess proof nodes')
        if fn&1 or fn==sn:
            r=node(p,r)
            while fn and not fn&1: fn>>=1; sn>>=1
        else: r=node(r,p)
        fn>>=1; sn>>=1
    need(sn==0,'short proof'); return r

class ProofVerifier:
    def __init__(self,descriptor):
        exact(descriptor,'log_public publisher_public origin signer')
        self.d=descriptor; self.log=load_pem(descriptor['log_public']); self.publisher=load_pem(descriptor['publisher_public'])
        need(der(self.log)!=der(self.publisher),'log and publisher key overlap')
        self.logid=sha(der(self.log)).hex()
    def verify(self,checkpoint,encoded):
        """Return validated log metadata; encoded is ASCII base64 of the API entry."""
        try:
            raw=un64(encoded); need(len(raw)<=262144,'oversize entry')
            e=json.loads(raw,object_pairs_hook=unique_pairs); exact(e,'uuid entry'); uid=e['uuid']; ent=e['entry']
            need(type(uid) is str and re.fullmatch('[0-9a-f]{64}|[0-9a-f]{80}',uid) is not None,'invalid entry UUID')
            need(ent['logID']==self.logid,'wrong log key')
            need(type(ent['logIndex']) is int and ent['logIndex']>=0 and type(ent['integratedTime']) is int and ent['integratedTime']>0,'invalid entry metadata')
            body=un64(ent['body']); b=json.loads(body,object_pairs_hook=unique_pairs)
            exact(b,'apiVersion kind spec'); need(b['apiVersion']=='0.0.1' and b['kind']=='hashedrekord','unsupported Rekor entry')
            spec=b['spec']; exact(spec,'data signature'); exact(spec['data'],'hash'); exact(spec['data']['hash'],'algorithm value'); exact(spec['signature'],'content publicKey'); exact(spec['signature']['publicKey'],'content')
            message=canonical(checkpoint)
            need(spec['data']['hash']=={'algorithm':'sha256','value':sha(message).hex()},'wrong checkpoint digest')
            key=load_pem(un64(spec['signature']['publicKey']['content']).decode('ascii')); need(der(key)==der(self.publisher),'wrong publisher')
            key.verify(un64(spec['signature']['content']),message,ec.ECDSA(hashes.SHA256()))
            v=ent['verification']; p=v['inclusionProof']; signed={k:ent[k] for k in ('body','integratedTime','logID','logIndex')}
            self.log.verify(un64(v['signedEntryTimestamp']),canonical(signed),ec.ECDSA(hashes.SHA256()))
            root=merkle_root(body,p['logIndex'],p['treeSize'],p['hashes']); need(root==hexhash(p['rootHash']),'invalid Merkle root')
            note=p['checkpoint']; text,lines=note.rsplit('\n\n',1); text+='\n'; fields=text.splitlines()
            need(len(fields)>=3 and fields[0]==self.d['origin'] and fields[1]==str(p['treeSize']) and un64(fields[2])==root,'signed checkpoint mismatch')
            valid=False
            for line in lines.splitlines():
                mark,name,sig=line.split(' '); blob=un64(sig)
                if mark=='—' and name==self.d['signer'] and blob[:4]==bytes.fromhex(self.logid)[:4]:
                    self.log.verify(blob[4:],text.encode('utf-8'),ec.ECDSA(hashes.SHA256())); valid=True
            need(valid,'no trusted checkpoint signature')
            # Rekor v1 UUID ends with the RFC6962 leaf hash, optionally prefixed by shard ID.
            need(uid.endswith(leaf(body).hex()),'UUID does not match leaf')
            return {'uuid':uid,'index':ent['logIndex'],'integrated_time':ent['integratedTime'],'size':p['treeSize'],'root':root.hex()}
        except Exception as e: raise Denied('invalid or missing Rekor inclusion evidence') from e

def encode_entry(uid,e): return b64(json.dumps({'uuid':uid,'entry':e},ensure_ascii=True,separators=(',',':')).encode())

def make_body(checkpoint,key):
    msg=canonical(checkpoint)
    return {'apiVersion':'0.0.1','kind':'hashedrekord','spec':{'data':{'hash':{'algorithm':'sha256','value':sha(msg).hex()}},'signature':{'content':b64(key.sign(msg,ec.ECDSA(hashes.SHA256()))),'publicKey':{'content':b64(pem(key.public_key()).encode())}}}}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

class RekorV1:
    def __init__(self,url,descriptor,publisher_key=None,timeout=15):
        need(url.startswith('https://') and not url.endswith('/'),'explicit HTTPS Rekor origin required')
        self.url=url; self.proofs=ProofVerifier(descriptor); self.key=publisher_key; self.timeout=timeout
        if publisher_key is not None: need(der(publisher_key.public_key())==der(self.proofs.publisher),'publisher key mismatch')
        self.http=urllib.request.build_opener(NoRedirect())
    def request(self,path,data=None):
        req=urllib.request.Request(self.url+path,data=data,headers={'Content-Type':'application/json','Accept':'application/json'})
        with self.http.open(req,timeout=self.timeout) as r:
            raw=r.read(262145); need(len(raw)<=262144,'Rekor response too large')
        return json.loads(raw,object_pairs_hook=unique_pairs)
    def get(self,uid):
        need(re.fullmatch('[0-9a-f]{64}|[0-9a-f]{80}',uid) is not None,'invalid entry ID')
        r=self.request('/api/v1/log/entries/'+uid); need(set(r)=={uid},'wrong entry ID'); return encode_entry(uid,r[uid])
    def publish(self,checkpoint):
        need(self.key is not None,'publisher key required'); data=canonical(make_body(checkpoint,self.key))
        r=self.request('/api/v1/log/entries',data); need(type(r) is dict and len(r)==1,'invalid Rekor response')
        uid=next(iter(r)); e=encode_entry(uid,r[uid])
        # A promise is never sufficient. Retry boundedly only for the exact returned ID.
        for attempt in range(4):
            try: self.proofs.verify(checkpoint,e); return e
            except Denied:
                if attempt==3: raise
                time.sleep(1); e=self.get(uid)
