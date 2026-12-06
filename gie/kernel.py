"""Small reference monitor. Local trusted operator owns database, clock and keys."""
import hashlib, json, re, secrets, sqlite3, time
from contextlib import contextmanager
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

class Denied(Exception): pass

def need(condition, reason):
    if not condition: raise Denied(reason)

def canonical(x):
    # Restricted JSON domain; no floats, non-string keys or non-ASCII text.
    def check(v):
        if type(v) is dict:
            for k, a in v.items():
                need(type(k) is str and k.isascii(), 'invalid key'); check(a)
        elif type(v) is list:
            for a in v: check(a)
        elif type(v) is str: need(v.isascii(), 'non-ASCII string')
        else: need(type(v) in (int, bool, type(None)), 'invalid JSON value')
    check(x)
    return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()

def digest(x): return 'sha256:'+hashlib.sha256(canonical(x)).hexdigest()
def blob_digest(x): return 'sha256:'+hashlib.sha256(x).hexdigest()
def pub(key): return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
def sign(key, principal, kind, payload):
    body={'principal':principal,'kind':kind,'payload':payload}
    return {**body,'signature':key.sign(b'GIE-v0.1\x00'+canonical(body)).hex()}

def exact(x, keys): need(type(x) is dict and set(x)==set(keys.split()), 'unexpected or missing fields')
def hash_ok(x): return type(x) is str and re.fullmatch(r'sha256:[0-9a-f]{64}',x) is not None

def verify(envelope, principal, key, kind):
    exact(envelope,'principal kind payload signature')
    need(envelope['principal']==principal and envelope['kind']==kind,'wrong signer or message type')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(envelope['signature']),b'GIE-v0.1\x00'+canonical({k:envelope[k] for k in ('principal','kind','payload')}))
    except Exception as exc: raise Denied('invalid signature') from exc
    return envelope['payload']

INVARIANTS={
'GIE-001':'No self-authorization of implementations',
'GIE-002':'Protected constraints require independent change authorization',
'GIE-003':'Missing invalid or stale evidence denies deployment',
'GIE-004':'Artifact traceable to specification',
'GIE-005':'Policy changes require independently authenticated approval',
'GIE-006':'Runtime violations require predefined containment or escalation',
'GIE-007':'Exceptions scoped attributable time-limited and auditable',
'GIE-008':'Evidence originates from authorized verification environment',
'GIE-009':'Authorization bound to exact artifact',
'GIE-010':'Governance infrastructure subject to independent verification'}
ROLES={'generator','verifier','approver','specifier','deployer','runtime','kernel'}
PERMISSIONS={'generator':['register_candidate'],'verifier':['submit_evidence'],'approver':['approve_deployment','approve_spec_change'],'specifier':['propose_spec_change'],'deployer':['consume_authorization'],'runtime':['report_outcome'],'kernel':['issue_decision','issue_authorization','attest_log']}

class Kernel:
    def __init__(self, db_path, signed_policy, root_public, kernel_key, now=None):
        self.clock=now or (lambda:int(time.time())); self.key=kernel_key
        p=verify(signed_policy,'root',root_public,'constitution')
        exact(p,'version domain invariants permissions principals initial_spec verification_baseline environment required_checks ttl_seconds')
        need(p['version']=='0.1' and p['invariants']==INVARIANTS and p['permissions']==PERMISSIONS,'unsupported constitution')
        need(type(p['domain']) is str and bool(p['domain']),'invalid domain')
        need(type(p['principals']) is dict and set(p['principals'])==ROLES,'invalid principals')
        keys=list(p['principals'].values()); need(len(set(keys+[root_public]))==len(keys)+1,'role keys must be distinct')
        for k in keys+[root_public]:
            need(type(k) is str and re.fullmatch(r'[0-9a-f]{64}',k) is not None,'noncanonical public key')
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(k))
        need(pub(kernel_key)==p['principals']['kernel'],'kernel key mismatch')
        need(all(hash_ok(p[k]) for k in ('initial_spec','verification_baseline','environment')),'invalid baseline hash')
        need(type(p['required_checks']) is list and len(p['required_checks'])>0 and all(type(c) is str and c for c in p['required_checks']) and len(set(p['required_checks']))==len(p['required_checks']),'invalid check policy')
        need(type(p['ttl_seconds']) is int and 0<p['ttl_seconds']<=86400,'invalid TTL')
        self.p=p; self.policy_hash=digest(signed_policy)
        self.db=sqlite3.connect(db_path,isolation_level=None); self.db.row_factory=sqlite3.Row
        self.db.executescript('''PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY CHECK(id=1), policy TEXT, spec TEXT, epoch INTEGER);
        CREATE TABLE IF NOT EXISTS candidates (id TEXT PRIMARY KEY, artifact TEXT, spec TEXT, epoch INTEGER, expires INTEGER, state TEXT, decision TEXT, auth TEXT);
        CREATE TABLE IF NOT EXISTS changes (id TEXT PRIMARY KEY, payload TEXT, state TEXT);
        CREATE TABLE IF NOT EXISTS objects (hash TEXT PRIMARY KEY, envelope TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY, event TEXT NOT NULL, hash TEXT NOT NULL UNIQUE);''')
        with self.tx():
            row=self.db.execute('SELECT * FROM meta WHERE id=1').fetchone()
            if row: need(row['policy']==self.policy_hash,'policy replacement rejected')
            else:
                self.db.execute('INSERT INTO meta VALUES(1,?,?,0)',(self.policy_hash,p['initial_spec']))
                self.log('BOOTSTRAP',{'policy':self.policy_hash,'spec':p['initial_spec']})
        self.verify_log()
    @contextmanager
    def tx(self):
        self.db.execute('BEGIN IMMEDIATE')
        try: yield; self.db.execute('COMMIT')
        except BaseException: self.db.execute('ROLLBACK'); raise
    def active(self): return self.db.execute('SELECT * FROM meta WHERE id=1').fetchone()
    def authenticate(self,e,role,kind):
        return verify(e,role,self.p['principals'][role],kind)
    def log(self,event,data):
        prev=self.db.execute('SELECT seq,hash FROM log ORDER BY seq DESC LIMIT 1').fetchone()
        seq=prev['seq']+1 if prev else 1
        payload={'seq':seq,'previous':prev['hash'] if prev else None,'time':self.clock(),'domain':self.p['domain'],'event':event,'data':data}
        e=sign(self.key,'kernel','audit',payload); h=digest(e)
        self.db.execute('INSERT INTO log VALUES(?,?,?)',(seq,canonical(e).decode(),h))
    def archive(self,envelope):
        h=digest(envelope); self.db.execute('INSERT OR IGNORE INTO objects VALUES(?,?)',(h,canonical(envelope).decode())); return h
    def verify_log(self):
        prev=None
        for i,row in enumerate(self.db.execute('SELECT * FROM log ORDER BY seq'),1):
            e=json.loads(row['event']); p=self.authenticate(e,'kernel','audit')
            need(row['seq']==i and p['seq']==i and p['previous']==prev and digest(e)==row['hash'],'audit chain invalid')
            prev=row['hash']
        need(prev is not None,'audit log missing'); return prev
    def checkpoint(self):
        head=self.verify_log(); seq=self.db.execute('SELECT MAX(seq) FROM log').fetchone()[0]
        return sign(self.key,'kernel','checkpoint',{'domain':self.p['domain'],'seq':seq,'head':head,'policy':self.policy_hash})
    def verify_checkpoint(self,checkpoint):
        p=self.authenticate(checkpoint,'kernel','checkpoint'); need(p['domain']==self.p['domain'] and p['policy']==self.policy_hash,'checkpoint scope')
        row=self.db.execute('SELECT hash FROM log WHERE seq=?',(p['seq'],)).fetchone()
        need(row is not None and row['hash']==p['head'],'audit rollback or fork')
        self.verify_log()
    def operate(self,name,fn):
        try:
            with self.tx(): return fn()
        except (Denied,ValueError,TypeError,KeyError,AttributeError) as exc:
            # Denials recorded separately after rolling back any attempted transition.
            with self.tx(): self.log('DENIED',{'operation':name,'reason':str(exc).encode('ascii','backslashreplace').decode()[:200]})
            raise Denied(str(exc)) from exc
    def register_candidate(self, request):
        def work():
            r=self.authenticate(request,'generator','register'); exact(r,'domain artifact request_id')
            need(r['domain']==self.p['domain'] and hash_ok(r['artifact']) and type(r['request_id']) is str and bool(r['request_id']),'invalid registration')
            cid=digest(request); a=self.active(); expires=self.clock()+self.p['ttl_seconds']
            need(self.db.execute('SELECT 1 FROM candidates WHERE id=?',(cid,)).fetchone() is None,'registration replay')
            self.db.execute('INSERT INTO candidates VALUES(?,?,?,?,?,?,NULL,NULL)',(cid,r['artifact'],a['spec'],a['epoch'],expires,'REGISTERED'))
            challenge={'candidate':cid,'domain':self.p['domain'],'artifact':r['artifact'],'spec':a['spec'],'epoch':a['epoch'],'policy':self.policy_hash,'verification_baseline':self.p['verification_baseline'],'environment':self.p['environment'],'expires':expires}
            self.archive(request); self.log('REGISTERED',challenge); return sign(self.key,'kernel','challenge',challenge)
        return self.operate('register',work)
    def row(self,cid,state):
        r=self.db.execute('SELECT * FROM candidates WHERE id=?',(cid,)).fetchone()
        need(r is not None and r['state']==state,'invalid state or replay')
        a=self.active(); need(r['epoch']==a['epoch'] and r['spec']==a['spec'],'stale specification epoch'); need(self.clock()<r['expires'],'expired candidate'); return r
    def submit_candidate(self,veb):
        def work():
            v=self.authenticate(veb,'verifier','veb'); exact(v,'challenge observed_artifact observed_spec observed_baseline observed_environment checks evidence_digest residual_risks')
            c=self.authenticate(v['challenge'],'kernel','challenge'); r=self.row(c['candidate'],'REGISTERED')
            expected={'candidate':r['id'],'domain':self.p['domain'],'artifact':r['artifact'],'spec':r['spec'],'epoch':r['epoch'],'policy':self.policy_hash,'verification_baseline':self.p['verification_baseline'],'environment':self.p['environment'],'expires':r['expires']}
            need(canonical(c)==canonical(expected),'challenge mismatch')
            need(v['observed_artifact']==r['artifact'] and v['observed_spec']==r['spec'] and v['observed_baseline']==self.p['verification_baseline'] and v['observed_environment']==self.p['environment'],'observed digest mismatch')
            need(hash_ok(v['evidence_digest']),'invalid evidence digest')
            need(type(v['checks']) is dict and set(v['checks'])==set(self.p['required_checks']) and all(x=='passed' for x in v['checks'].values()),'mandatory verification not passed')
            need(type(v['residual_risks']) is list and all(type(x) is str and x for x in v['residual_risks']) and len(set(v['residual_risks']))==len(v['residual_risks']),'invalid risks')
            d={'challenge':c,'veb_digest':digest(veb),'evidence_digest':v['evidence_digest'],'residual_risks':v['residual_risks'],'verdict':'eligible'}
            decision=sign(self.key,'kernel','decision',d)
            self.db.execute('UPDATE candidates SET state=?,decision=? WHERE id=?',('VERIFIED',canonical(decision).decode(),r['id']))
            self.archive(veb); self.log('VERIFIED',{'candidate':r['id'],'decision':digest(decision),'veb':digest(veb)}); return decision
        return self.operate('submit_candidate',work)
    def authorize_deployment(self,decision,approval):
        def work():
            d=self.authenticate(decision,'kernel','decision'); r=self.row(d['challenge']['candidate'],'VERIFIED')
            need(canonical(decision).decode()==r['decision'],'decision mismatch')
            a=self.authenticate(approval,'approver','approval'); exact(a,'domain decision accepted_risks')
            need(a=={'domain':self.p['domain'],'decision':digest(decision),'accepted_risks':d['residual_risks']},'approval scope or risk mismatch')
            payload={'challenge':d['challenge'],'decision':digest(decision),'veb_digest':d['veb_digest'],'evidence_digest':d['evidence_digest'],'approval':digest(approval),'authorization_id':secrets.token_hex(16)}
            auth=sign(self.key,'kernel','authorization',payload)
            self.db.execute('UPDATE candidates SET state=?,auth=? WHERE id=?',('AUTHORIZED',canonical(auth).decode(),r['id']))
            self.archive(approval); self.log('AUTHORIZED',{'candidate':r['id'],'authorization':digest(auth),'approval':digest(approval)}); return auth
        return self.operate('authorize',work)
    def consume_authorization(self,auth,request,artifact_bytes):
        def work():
            p=self.authenticate(auth,'kernel','authorization'); r=self.row(p['challenge']['candidate'],'AUTHORIZED')
            need(canonical(auth).decode()==r['auth'],'authorization mismatch')
            q=self.authenticate(request,'deployer','deploy'); exact(q,'domain authorization artifact')
            need(q=={'domain':self.p['domain'],'authorization':digest(auth),'artifact':r['artifact']} and blob_digest(artifact_bytes)==r['artifact'],'artifact substitution or invalid deployment request')
            self.db.execute('UPDATE candidates SET state=? WHERE id=?',('CONSUMED',r['id']))
            self.archive(request); self.log('CONSUMED',{'candidate':r['id'],'artifact':r['artifact'],'authorization':digest(auth)})
            return sign(self.key,'kernel','release_receipt',{'candidate':r['id'],'artifact':r['artifact'],'authorization':digest(auth),'domain':self.p['domain']})
        return self.operate('consume',work)
    def propose_spec_change(self,proposal):
        def work():
            p=self.authenticate(proposal,'specifier','spec_proposal'); exact(p,'domain old_spec new_spec epoch justification')
            a=self.active(); need(p['domain']==self.p['domain'] and p['old_spec']==a['spec'] and type(p['epoch']) is int and p['epoch']==a['epoch'] and hash_ok(p['new_spec']) and p['new_spec']!=a['spec'] and type(p['justification']) is str and bool(p['justification'].strip()),'invalid specification proposal')
            cid=digest(proposal); need(self.db.execute('SELECT 1 FROM changes WHERE id=?',(cid,)).fetchone() is None,'proposal replay')
            self.db.execute('INSERT INTO changes VALUES(?,?,?)',(cid,canonical(p).decode(),'PROPOSED')); self.archive(proposal); self.log('SPEC_PROPOSED',{'id':cid,**p}); return cid
        return self.operate('propose_spec',work)
    def approve_spec_change(self,approval):
        def work():
            p=self.authenticate(approval,'approver','spec_approval'); exact(p,'domain proposal epoch')
            r=self.db.execute('SELECT * FROM changes WHERE id=?',(p['proposal'],)).fetchone(); a=self.active()
            need(p['domain']==self.p['domain'] and r is not None and r['state']=='PROPOSED' and type(p['epoch']) is int and p['epoch']==a['epoch'],'invalid spec approval')
            proposal=json.loads(r['payload']); need(proposal['epoch']==a['epoch'] and proposal['old_spec']==a['spec'],'stale proposal')
            self.db.execute('UPDATE meta SET spec=?,epoch=epoch+1 WHERE id=1',(proposal['new_spec'],)); self.db.execute('UPDATE changes SET state=? WHERE id=?',('ACTIVATED',r['id']))
            self.archive(approval); self.log('SPEC_ACTIVATED',{'proposal':r['id'],'spec':proposal['new_spec'],'epoch':a['epoch']+1,'approval':digest(approval)})
            return proposal['new_spec']
        return self.operate('approve_spec',work)
    def report_outcome(self,report):
        def work():
            p=self.authenticate(report,'runtime','outcome'); exact(p,'domain candidate artifact outcome evidence_digest')
            r=self.db.execute('SELECT * FROM candidates WHERE id=?',(p['candidate'],)).fetchone()
            need(p['domain']==self.p['domain'] and r is not None and r['state']=='CONSUMED' and p['artifact']==r['artifact'] and p['outcome'] in ('aligned','mismatch') and hash_ok(p['evidence_digest']),'invalid runtime report')
            state='OUTCOME_ALIGNED' if p['outcome']=='aligned' else 'CONTAINMENT_REQUIRED'
            self.db.execute('UPDATE candidates SET state=? WHERE id=?',(state,r['id'])); self.archive(report); self.log(state,{'report':digest(report),'candidate':r['id'],'classification':'triage_required' if p['outcome']=='mismatch' else 'none'}); return state
        return self.operate('report_outcome',work)
    def query_state(self,candidate):
        r=self.db.execute('SELECT * FROM candidates WHERE id=?',(candidate,)).fetchone(); need(r is not None,'unknown candidate'); a=self.active()
        return {'candidate':candidate,'state':r['state'],'artifact':r['artifact'],'spec':r['spec'],'epoch':r['epoch'],'current_epoch':a['epoch'],'expired':self.clock()>=r['expires']}
