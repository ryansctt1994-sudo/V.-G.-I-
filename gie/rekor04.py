"""Restricted Rekor v1 publisher/reader. Persist exact signed body before POST.
Live compatibility is not claimed until the opt-in smoke test succeeds.
"""
from contextlib import closing
import json, sqlite3, time, urllib.error, urllib.parse
from pathlib import Path
from .kernel import canonical, digest, need, Denied
from .rekor import RekorV1, make_body, encode_entry, leaf, un64

class Reader(RekorV1):
    def consistency(self,old,new):
        if old==new:return []
        # Restrict to one pinned shard, identified by the signed checkpoint origin.
        tree_id=self.proofs.d['origin'].rsplit(' - ',1)[-1]
        need(tree_id.isdigit(),'pinned numeric shard required')
        q=urllib.parse.urlencode({'firstSize':old,'lastSize':new,'treeID':tree_id})
        r=self.request('/api/v1/log/proof?'+q)
        need(type(r) is dict and type(r.get('hashes')) is list,'missing consistency proof'); return r['hashes']
    def search(self,query):
        return self.request('/api/v1/index/retrieve',canonical(query))

class Publisher:
    """Independent durable idempotency cache. No signing key in kernel process.
    Only exact body replay permitted; never regenerate ECDSA after uncertain POST.
    """
    @staticmethod
    def provision(path):
        need(not Path(path).exists(),'publisher already provisioned')
        with closing(sqlite3.connect(path)) as db:db.execute('CREATE TABLE posts(id TEXT PRIMARY KEY,batch TEXT NOT NULL,body TEXT NOT NULL,uuid TEXT)')
    def __init__(self,path,backend,validate,sleep=time.sleep):
        self.backend=backend; self.validate=validate; self.sleep=sleep
        self.db=sqlite3.connect('file:'+str(Path(path).resolve())+'?mode=rw',uri=True,isolation_level=None); self.db.execute('PRAGMA synchronous=FULL'); self.db.execute('SELECT id FROM posts LIMIT 1')
    def __call__(self,batch):
        self.validate(batch); id=digest(batch); row=self.db.execute('SELECT batch,body,uuid FROM posts WHERE id=?',(id,)).fetchone()
        if row is None:
            body=canonical(make_body(batch,self.backend.key)); self.db.execute('INSERT INTO posts VALUES(?,?,?,NULL)',(id,canonical(batch).decode(),body.decode())); row=(canonical(batch).decode(),body.decode(),None)
        need(row[0]==canonical(batch).decode(),'publisher commitment mismatch'); data=row[1].encode(); uid=row[2]
        if uid:
            self.backend.proofs.verify(batch,self.backend.get(uid)); return uid
        # Lookup exact prepared leaf before POST (lost response recovery). An index
        # miss is NOT a latestness proof. The API's dedup semantics are a dependency.
        raw_uid=leaf(data).hex()
        for attempt in range(5):
            try:
                try: entry=self.backend.get(raw_uid)
                except urllib.error.HTTPError as e:
                    if e.code!=404:raise
                    try:r=self.backend.request('/api/v1/log/entries',data)
                    except urllib.error.HTTPError as conflict:
                        if conflict.code!=409:raise
                        # Search by hash, but accept only the exact prepared body.
                        ids=self.backend.search({'hash':'sha256:'+json.loads(data)['spec']['data']['hash']['value']})
                        matches=[]
                        for i in ids:
                            en=self.backend.get(i); obj=json.loads(un64(en));
                            if un64(obj['entry']['body'])==data:matches.append(en)
                        need(len(matches)==1,'ambiguous or missing prepared entry'); entry=matches[0]
                    else:
                        need(type(r) is dict and len(r)==1,'bad publication response'); uid=next(iter(r)); entry=encode_entry(uid,r[uid])
                obj=json.loads(un64(entry)); uid=obj['uuid']; need(un64(obj['entry']['body'])==data,'prepared entry body mismatch')
                try:self.backend.proofs.verify(batch,entry)
                except Denied:
                    entry=self.backend.get(uid); self.backend.proofs.verify(batch,entry)
                self.db.execute('UPDATE posts SET uuid=? WHERE id=?',(uid,id)); return uid
            except (OSError,Denied) as e:
                if isinstance(e,urllib.error.HTTPError) and e.code not in (429,500,502,503,504):raise
                if attempt==4:raise
                delay=2**attempt
                if isinstance(e,urllib.error.HTTPError):
                    retry=e.headers.get('Retry-After',''); delay=max(delay,int(retry)) if retry.isdigit() else delay
                need(delay<=60,'Retry-After exceeds bounded retry window'); self.sleep(delay)
        raise Denied('publication unavailable')
