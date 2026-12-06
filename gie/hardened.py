"""v0.2 witnessed reference monitor. Single writer, synchronous witness, no recovery bypass."""
import json, secrets, sqlite3
from pathlib import Path
from .kernel import Kernel, Denied, need, exact, sign, verify, digest, pub, canonical


def state_snapshot(k):
    # All mutable application state, including archived signed objects, not just log head.
    return {table:[dict(r) for r in k.db.execute(f'SELECT * FROM {table} ORDER BY {key}')]
            for table,key in [('meta','id'),('candidates','id'),('changes','id'),('objects','hash')]}


def extension(k, after):
    return [json.loads(r[0]) for r in k.db.execute('SELECT event FROM log WHERE seq>? ORDER BY seq',(after,))]


def checkpoint(k):
    head=k.verify_log(); seq=k.db.execute('SELECT MAX(seq) FROM log').fetchone()[0]
    return sign(k.key,'kernel','witness_checkpoint',{'domain':k.p['domain'],'policy':k.policy_hash,'seq':seq,'head':head,'state':digest(state_snapshot(k))})


def trust_config(config, root_public, constitution):
    p=verify(config,'root',root_public,'v02_trust')
    exact(p,'version domain policy witness_public')
    need(p['version']=='0.2' and p['domain']==constitution['payload']['domain'] and p['policy']==digest(constitution),'trust config scope')
    key=p['witness_public']; need(type(key) is str and len(key)==64 and key==key.lower() and len(bytes.fromhex(key))==32,'invalid witness key')
    need(key not in [root_public,*constitution['payload']['principals'].values()],'witness key overlap')
    return p


class Witness:
    """Independent storage and signer. Provision explicitly; never auto-create on startup."""
    @staticmethod
    def provision(path):
        need(not Path(path).exists(),'witness already provisioned')
        with sqlite3.connect(path) as db:
            db.execute('CREATE TABLE checkpoints(seq INTEGER PRIMARY KEY, envelope TEXT NOT NULL)')
    def __init__(self,path,key,constitution,root_public,config):
        p=verify(constitution,'root',root_public,'constitution'); self.trust=trust_config(config,root_public,constitution)
        need(pub(key)==self.trust['witness_public'],'wrong witness key'); self.key=key; self.kernel_public=p['principals']['kernel']
        self.db=sqlite3.connect('file:'+str(Path(path).resolve())+'?mode=rw',uri=True,isolation_level=None)
        self.db.execute('PRAGMA synchronous=FULL'); self.db.execute('SELECT seq FROM checkpoints LIMIT 1')
    def latest(self):
        r=self.db.execute('SELECT envelope FROM checkpoints ORDER BY seq DESC LIMIT 1').fetchone()
        return json.loads(r[0]) if r else None
    def validate_checkpoint(self,c):
        p=verify(c,'kernel',self.kernel_public,'witness_checkpoint'); exact(p,'domain policy seq head state')
        need(p['domain']==self.trust['domain'] and p['policy']==self.trust['policy'] and type(p['seq']) is int and p['seq']>0,'checkpoint scope')
        from .kernel import hash_ok
        need(hash_ok(p['head']) and hash_ok(p['state']),'invalid checkpoint digests'); return p
    def handle(self,req):
        # Signed kernel requests prevent anonymous checkpoint publication.
        p=verify(req,'kernel',self.kernel_public,'witness_request'); exact(p,'domain policy nonce op checkpoint entries')
        need(p['domain']==self.trust['domain'] and p['policy']==self.trust['policy'] and type(p['nonce']) is str and len(p['nonce'])==64,'witness request scope')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            last=self.latest()
            if p['op']=='status': need(p['checkpoint'] is None and p['entries']==[],'invalid status request')
            elif p['op']=='append':
                c=p['checkpoint']; cp=self.validate_checkpoint(c); old=self.validate_checkpoint(last) if last else None
                seq=old['seq'] if old else 0; head=old['head'] if old else None
                need(type(p['entries']) is list and len(p['entries'])>0,'empty extension')
                for e in p['entries']:
                    a=verify(e,'kernel',self.kernel_public,'audit'); exact(a,'seq previous time domain event data'); seq+=1
                    need(a['seq']==seq and a['previous']==head and a['domain']==self.trust['domain'],'fork or rollback')
                    if seq==1: need(a['event']=='BOOTSTRAP' and a['data']['policy']==self.trust['policy'],'bad genesis')
                    head=digest(e)
                need(cp['seq']==seq and cp['head']==head,'checkpoint does not bind extension')
                self.db.execute('INSERT INTO checkpoints VALUES(?,?)',(seq,canonical(c).decode())); last=c
            else: raise Denied('unknown witness operation')
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise
        return sign(self.key,'witness','witness_receipt',{'domain':self.trust['domain'],'policy':self.trust['policy'],'nonce':p['nonce'],'checkpoint':last})


class WitnessedKernel:
    """Wrap the legacy protocol. Never release a result until witness acknowledges commit.
    DB and witness cannot be committed atomically: divergence is deliberately a halt.
    """
    def __init__(self,k,config,root_public,constitution,witness_call,allow_genesis=False):
        self.k=k; self.trust=trust_config(config,root_public,constitution); self.call=witness_call; self.halted=False
        try:
            local=checkpoint(k); remote=self.exchange('status')
            if remote is None:
                need(allow_genesis and local['payload']['seq']==1,'unwitnessed database; explicit genesis required')
                self.publish(local,0)
            else: need(canonical(remote)==canonical(local),'witness/local divergence; manual recovery required')
            self.last=local
        except Exception:
            self.halted=True; raise
    def exchange(self,op,cp=None,entries=None):
        nonce=secrets.token_hex(32)
        req=sign(self.k.key,'kernel','witness_request',{'domain':self.trust['domain'],'policy':self.trust['policy'],'nonce':nonce,'op':op,'checkpoint':cp,'entries':entries or []})
        r=verify(self.call(req),'witness',self.trust['witness_public'],'witness_receipt'); exact(r,'domain policy nonce checkpoint')
        need(r['domain']==self.trust['domain'] and r['policy']==self.trust['policy'] and r['nonce']==nonce,'invalid witness receipt scope or replay')
        return r['checkpoint']
    def publish(self,local,after):
        remote=self.exchange('append',local,extension(self.k,after)); need(canonical(remote)==canonical(local),'witness did not acknowledge exact state')
    def handle(self,request):
        need(not self.halted,'kernel halted')
        # Authenticate state continuity even for reads. Do not silently accept an unwitnessed suffix.
        try:
            local=checkpoint(self.k); remote=self.exchange('status')
            need(canonical(local)==canonical(self.last)==canonical(remote),'witness/local divergence')
        except Exception as exc:
            self.halted=True; raise Denied('witness continuity unavailable; kernel halted') from exc
        error=None
        try: result=self.dispatch(request)
        except Denied as exc: error=exc
        except Exception as exc:
            self.halted=True; raise Denied('unexpected transition failure; kernel halted') from exc
        try:
            new=checkpoint(self.k)
            if new!=local: self.publish(new,local['payload']['seq'])
            self.last=new
        except Exception as exc:
            self.halted=True; raise Denied('commit not witnessed; kernel halted; no authorization released') from exc
        if error: raise error
        return result
    def dispatch(self,r):
        exact(r,'op args'); a=r['args']; k=self.k
        if r['op']=='register': exact(a,'request'); return k.register_candidate(a['request'])
        if r['op']=='submit': exact(a,'veb'); return k.submit_candidate(a['veb'])
        if r['op']=='authorize': exact(a,'decision approval'); return k.authorize_deployment(a['decision'],a['approval'])
        if r['op']=='consume':
            exact(a,'authorization request artifact_hex')
            try: artifact=bytes.fromhex(a['artifact_hex'])
            except (ValueError,TypeError) as exc: raise Denied('invalid artifact encoding') from exc
            return k.consume_authorization(a['authorization'],a['request'],artifact)
        if r['op']=='propose_spec': exact(a,'proposal'); return k.propose_spec_change(a['proposal'])
        if r['op']=='approve_spec': exact(a,'approval'); return k.approve_spec_change(a['approval'])
        if r['op']=='outcome': exact(a,'report'); return k.report_outcome(a['report'])
        if r['op']=='query':
            exact(a,'request'); q=k.authenticate(a['request'],'generator','query'); exact(q,'domain candidate nonce'); need(q['domain']==k.p['domain'],'query scope')
            return sign(k.key,'kernel','query_result',{'nonce':q['nonce'],'state':k.query_state(q['candidate'])})
        raise Denied('unknown operation')
