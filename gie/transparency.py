"""v0.3: independent continuity registry with synchronous Rekor inclusion.
Every changed checkpoint is anchored, not merely releases. Single writer; no silent recovery.
"""
import json, secrets, time
from .kernel import canonical, digest, sign, verify, exact, need, Denied
from .hardened import Witness, WitnessedKernel, checkpoint, trust_config
from .rekor import ProofVerifier


def config03(cfg,root,constitution,local_cfg,external_cfg):
    p=verify(cfg,'root',root,'v03_trust'); exact(p,'version domain policy local external proof max_silence')
    local=trust_config(local_cfg,root,constitution); ext=trust_config(external_cfg,root,constitution)
    need(p['version']=='0.3' and p['domain']==local['domain'] and p['policy']==local['policy'] and p['local']==digest(local_cfg) and p['external']==digest(external_cfg),'transparency trust scope')
    need(local['witness_public']!=ext['witness_public'],'external key overlap')
    need(type(p['max_silence']) is int and 1<=p['max_silence']<=86400,'invalid silence window')
    ProofVerifier(p['proof']); return p

class TransparencyWitness:
    """Independently administered registry. Its storage is a freshness trust root.
    No response until inclusion evidence is verified and committed. A missing anchor halts.
    """
    @staticmethod
    def provision(path):
        Witness.provision(path)
        import sqlite3
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE anchors(seq INTEGER PRIMARY KEY, entry TEXT NOT NULL, observed INTEGER NOT NULL)')
    def __init__(self,path,key,constitution,root,local_cfg,external_cfg,cfg,backend,clock=None):
        self.cfg=config03(cfg,root,constitution,local_cfg,external_cfg); self.w=Witness(path,key,constitution,root,external_cfg)
        self.db=self.w.db; self.backend=backend; self.proofs=ProofVerifier(self.cfg['proof']); self.clock=clock or (lambda:int(time.time()))
        self.db.execute('SELECT seq FROM anchors LIMIT 1'); self.halted=False
    def latest_anchor(self,live=True):
        cp=self.w.latest(); row=self.db.execute('SELECT seq,entry,observed FROM anchors ORDER BY seq DESC LIMIT 1').fetchone()
        if cp is None:
            need(row is None,'registry inconsistency'); return None,None,None
        need(row is not None and row[0]==cp['payload']['seq'],'unanchored external commit')
        old=self.proofs.verify(cp,row[1]); entry=self.backend.get(old['uuid']) if live else row[1]
        new=self.proofs.verify(cp,entry); need(new['uuid']==old['uuid'] and new['index']==old['index'] and new['integrated_time']==old['integrated_time'],'entry substitution')
        need(new['size']>=old['size'],'older signed tree checkpoint')
        if new['size']==old['size']: need(new['root']==old['root'],'same-size tree fork')
        return cp,entry,row[2]
    def health(self):
        """Run from an independent scheduler; errors and silence are alerts, not success."""
        try:
            cp,_,observed=self.latest_anchor()
            need(not self.halted and cp is not None and 0<=self.clock()-observed<=self.cfg['max_silence'],'checkpoint silence or registry halt')
            return {'healthy':True,'sequence':cp['payload']['seq'],'age':self.clock()-observed}
        except Exception as e: return {'healthy':False,'reason':str(e)[:200]}
    def handle(self,req):
        need(not self.halted,'external registry halted')
        p=verify(req,'kernel',self.w.kernel_public,'witness_request'); exact(p,'domain policy nonce op checkpoint entries')
        # Authenticate and check current anchor before allowing any extension.
        cp,entry,observed=self.latest_anchor()
        if cp is not None: need(0<=self.clock()-observed<=self.cfg['max_silence'],'checkpoint silence; operator recovery required')
        try:
            receipt=self.w.handle(req)
            if p['op']=='append':
                cp=receipt['payload']['checkpoint']; entry=self.backend.publish(cp); meta=self.proofs.verify(cp,entry)
                need(0<=self.clock()-meta['integrated_time']<=self.cfg['max_silence'],'stale log publication')
                self.db.execute('INSERT INTO anchors VALUES(?,?,?)',(cp['payload']['seq'],entry,self.clock()))
            return {'receipt':receipt,'entry':entry}
        except Exception:
            # Could have committed locally or published without recording receipt. Never guess.
            self.halted=True; raise

class TransparencyKernel(WitnessedKernel):
    def __init__(self,k,local_cfg,root,constitution,local_call,external_cfg,cfg,external_call,allow_genesis=False):
        self.tcfg=config03(cfg,root,constitution,local_cfg,external_cfg); self.external=external_call
        self.ext_public=external_cfg['payload']['witness_public']; self.proofs=ProofVerifier(self.tcfg['proof']); self.anchor=None
        super().__init__(k,local_cfg,root,constitution,local_call,allow_genesis)
    def exchange(self,op,cp=None,entries=None):
        local=super().exchange(op,cp,entries)
        nonce=secrets.token_hex(32); req=sign(self.k.key,'kernel','witness_request',{'domain':self.trust['domain'],'policy':self.trust['policy'],'nonce':nonce,'op':op,'checkpoint':cp,'entries':entries or []})
        response=self.external(req); exact(response,'receipt entry')
        r=verify(response['receipt'],'witness',self.ext_public,'witness_receipt'); exact(r,'domain policy nonce checkpoint')
        need(r['domain']==self.trust['domain'] and r['policy']==self.trust['policy'] and r['nonce']==nonce,'external receipt replay or wrong scope')
        need(canonical(r['checkpoint'])==canonical(local),'external/local divergence')
        if local is None: need(response['entry'] is None,'unexpected genesis anchor')
        else:
            self.proofs.verify(local,response['entry']); self.anchor=response['entry']
        return local
    def dispatch(self,r):
        if r.get('op')=='heartbeat':
            exact(r,'op args'); exact(r['args'],'request')
            def work():
                q=self.k.authenticate(r['args']['request'],'runtime','heartbeat'); exact(q,'domain nonce time')
                need(q['domain']==self.k.p['domain'] and type(q['time']) is int and 0<=self.k.clock()-q['time']<=60 and type(q['nonce']) is str and len(q['nonce'])==64,'invalid heartbeat')
                h=digest(r['args']['request']); need(self.k.db.execute('SELECT 1 FROM objects WHERE hash=?',(h,)).fetchone() is None,'heartbeat replay')
                self.k.archive(r['args']['request']); self.k.log('HEARTBEAT',{'request':h}); return {'heartbeat':True}
            return self.k.operate('heartbeat',work)
        return super().dispatch(r)
