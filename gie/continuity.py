"""v0.4 chain and monitor primitives. All messages are untrusted until verified.
Publication sequence is independent of audit-event sequence. One pinned log shard.
"""
from contextlib import closing
import json, sqlite3, secrets, time
from pathlib import Path
from .kernel import canonical, digest, sign, verify, need, exact, pub, hash_ok, Denied
from .rekor import ProofVerifier, leaf, node, hexhash, sha


def consistency(old_size, new_size, old_root, new_root, path):
    """RFC 6962 prefix verification; rejects short/excess paths and same-size forks."""
    need(type(old_size) is int and type(new_size) is int and 0 < old_size <= new_size < 2**63, 'tree size regression')
    a,b=hexhash(old_root),hexhash(new_root)
    need(type(path) is list and len(path)<=64,'invalid consistency path')
    if old_size==new_size:
        need(a==b and not path,'same-size split view'); return
    fn,sn=old_size-1,new_size-1
    while fn&1: fn>>=1; sn>>=1
    p=[hexhash(x) for x in path]
    if fn==0: fr=sr=a
    else:
        need(bool(p),'missing consistency proof'); fr=sr=p.pop(0)
    for h in p:
        need(sn!=0,'excess consistency nodes')
        if fn&1 or fn==sn:
            fr=node(h,fr); sr=node(h,sr)
            while fn and not fn&1: fn>>=1; sn>>=1
        else: sr=node(sr,h)
        fn>>=1; sn>>=1
    need(sn==0 and fr==a and sr==b,'inconsistent tree heads')


def merkle(items):
    need(0<len(items)<=32,'batch size outside limit')
    def root(xs):
        if len(xs)==1:return leaf(canonical(xs[0]))
        n=1<<((len(xs)-1).bit_length()-1); return node(root(xs[:n]),root(xs[n:]))
    return 'sha256:'+root(items).hex()


def make_batch(key, cps, seq, previous):
    need(bool(cps),'empty batch'); p=cps[-1]['payload']
    return sign(key,'kernel','v04_batch',{'domain':p['domain'],'policy':p['policy'],'seq':seq,'prev_checkpoint_hash':previous,'state_digest':p['state'],'root':merkle(cps),'checkpoints':cps})


def validate_batch(batch, cfg, previous):
    p=verify(batch,'kernel',cfg['kernel_public'],'v04_batch')
    exact(p,'domain policy seq prev_checkpoint_hash state_digest root checkpoints')
    need(p['domain']==cfg['domain'] and p['policy']==cfg['policy'],'batch scope')
    need(type(p['seq']) is int and p['seq']==(previous['payload']['seq']+1 if previous else 1) and p['prev_checkpoint_hash']==(digest(previous) if previous else None),'chain gap fork or repeated sequence')
    cps=p['checkpoints']; need(type(cps) is list and merkle(cps)==p['root'],'invalid batch root')
    last=previous['payload']['checkpoints'][-1]['payload']['seq'] if previous else 0
    for cp in cps:
        c=verify(cp,'kernel',cfg['kernel_public'],'witness_checkpoint'); exact(c,'domain policy seq head state')
        need(c['domain']==cfg['domain'] and c['policy']==cfg['policy'] and type(c['seq']) is int and c['seq']>last and hash_ok(c['state']) and hash_ok(c['head']),'invalid checkpoint order or scope'); last=c['seq']
    need(p['state_digest']==cps[-1]['payload']['state'],'batch state mismatch'); return p


def trust04(envelope,root,constitution,local_cfg):
    from .hardened import trust_config
    local=trust_config(local_cfg,root,constitution); p=verify(envelope,'root',root,'v04_trust')
    exact(p,'domain policy kernel_public local monitors quorum proof max_age ownership')
    need(p['domain']==local['domain'] and p['policy']==local['policy'] and p['local']==digest(local_cfg) and p['kernel_public']==constitution['payload']['principals']['kernel'],'v04 trust scope')
    m=p['monitors']; need(type(m) is dict and all(type(n) is str and n.isascii() and n.isalnum() for n in m) and len(m)>=2 and p['quorum']==len(m),'v04 requires all enrolled monitors (N-of-N)')
    keys=list(m.values()); need(all(type(k) is str and len(k)==64 and bytes.fromhex(k).hex()==k for k in keys),'invalid monitor keys')
    allkeys=[root,local['witness_public'],*constitution['payload']['principals'].values(),*keys]; need(len(set(allkeys))==len(allkeys),'authority key overlap')
    need(type(p['max_age']) is int and 1<=p['max_age']<=86400,'invalid freshness bound'); ProofVerifier(p['proof']); return p


class Monitor:
    """Independent durable prefix witness. A monitor must fetch entries itself.
    Synchronous ingest is a write quorum; scheduled polling alone is insufficient.
    """
    @staticmethod
    def provision(path):
        need(not Path(path).exists(),'monitor already provisioned')
        with closing(sqlite3.connect(path)) as db:
            db.executescript('CREATE TABLE chain(seq INTEGER PRIMARY KEY,batch TEXT NOT NULL,meta TEXT NOT NULL); CREATE TABLE tree_heads(size INTEGER PRIMARY KEY,root TEXT NOT NULL,entry TEXT NOT NULL);')
    def __init__(self,path,name,key,cfg,backend,clock=None):
        need(name in cfg['monitors'] and pub(key)==cfg['monitors'][name],'wrong monitor key')
        self.name=name; self.key=key; self.cfg=cfg; self.backend=backend; self.proofs=ProofVerifier(cfg['proof']); self.clock=clock or (lambda:int(time.time()))
        self.db=sqlite3.connect('file:'+str(Path(path).resolve())+'?mode=rw',uri=True,isolation_level=None); self.db.execute('PRAGMA synchronous=FULL'); self.db.execute('SELECT seq FROM chain LIMIT 1'); self.db.execute('SELECT size FROM tree_heads LIMIT 1')
    def latest(self):
        r=self.db.execute('SELECT batch,meta FROM chain ORDER BY seq DESC LIMIT 1').fetchone(); return (json.loads(r[0]),json.loads(r[1])) if r else (None,None)
    def remember_tree(self,meta,entry):
        row=self.db.execute('SELECT root FROM tree_heads WHERE size=?',(meta['size'],)).fetchone()
        if row:need(row[0]==meta['root'],'previously observed same-size fork')
        else:self.db.execute('INSERT INTO tree_heads VALUES(?,?,?)',(meta['size'],meta['root'],entry))
    def observe(self,batch,uid):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old,oldmeta=self.latest(); p=batch['payload']; seq=p['seq']
            row=self.db.execute('SELECT batch,meta FROM chain WHERE seq=?',(seq,)).fetchone()
            if row:
                need(canonical(batch).decode()==row[0],'monitor fork at repeated sequence'); need(json.loads(row[1])['uuid']==uid,'duplicate publication identity')
                # Historical exact retry is idempotent, not a new chain entry.
                self.db.execute('COMMIT'); return
            validate_batch(batch,self.cfg,old)
            encoded=self.backend.get(uid); meta=self.proofs.verify(batch,encoded)
            if oldmeta:
                consistency(oldmeta['size'],meta['size'],oldmeta['root'],meta['root'],self.backend.consistency(oldmeta['size'],meta['size']))
                need(meta['index']>oldmeta['index'],'publication order regression')
            need(0<=self.clock()-meta['integrated_time']<=self.cfg['max_age'],'stale inclusion')
            self.remember_tree(meta,encoded); self.db.execute('INSERT INTO chain VALUES(?,?,?)',(seq,canonical(batch).decode(),canonical(meta).decode())); self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:self.db.execute('ROLLBACK')
            raise
    def status(self,nonce):
        need(type(nonce) is str and len(nonce)==64,'invalid monitor challenge')
        batch,meta=self.latest()
        # Old entries are re-fetched and their view checked on every status.
        if batch:
            encoded=self.backend.get(meta['uuid']); new=self.proofs.verify(batch,encoded)
            consistency(meta['size'],new['size'],meta['root'],new['root'],self.backend.consistency(meta['size'],new['size']))
            need(0<=self.clock()-new['integrated_time']<=self.cfg['max_age'],'monitor heartbeat silence')
            meta=new
            self.db.execute('BEGIN IMMEDIATE')
            try:
                self.remember_tree(meta,encoded); self.db.execute('UPDATE chain SET meta=? WHERE seq=?',(canonical(meta).decode(),batch['payload']['seq']));self.db.execute('COMMIT')
            except BaseException:
                self.db.execute('ROLLBACK');raise
        return sign(self.key,self.name,'v04_status',{'domain':self.cfg['domain'],'policy':self.cfg['policy'],'nonce':nonce,'time':self.clock(),'seq':batch['payload']['seq'] if batch else 0,'hash':digest(batch) if batch else None,'tree':meta})
    def handle(self,r):
        if r.get('op')=='observe':
            exact(r,'op batch uuid nonce'); self.observe(r['batch'],r['uuid']); return self.status(r['nonce'])
        exact(r,'op nonce'); need(r['op']=='status','unknown monitor op'); return self.status(r['nonce'])
