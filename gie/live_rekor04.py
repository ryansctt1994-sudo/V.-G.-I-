"""Explicit opt-in public smoke test. Publishes throwaway commitments only.
Requires independently obtained pinned Rekor v1 log public key and shard origin,
and the signed tree head the preflight read (--start-size, --start-root).
Keeps the evidence an outsider needs to recompute and check every published
commitment in --evidence (see gie.live_evidence); the run fails if it cannot.
"""
import argparse, re, tempfile, uuid, json, urllib.parse
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from .kernel import sign,pub,digest,blob_digest,need
from .demo import bootstrap,ARTIFACT,evidence,approve,deploy_request
from .hardened import Witness
from .continuity import Monitor, consistency
from .distributed import DistributedKernel,JournalKernel
from .rekor import pem
from .rekor04 import Reader,Publisher
from .live_evidence import Evidence

REKOR='https://rekor.sigstore.dev'

def parse(argv=None):
    a=argparse.ArgumentParser();a.add_argument('--log-key',type=Path,required=True);a.add_argument('--origin',required=True);a.add_argument('--signer',required=True);a.add_argument('--publish',action='store_true')
    a.add_argument('--evidence',type=Path,required=True,help='new or empty directory that receives the evidence')
    a.add_argument('--start-size',type=int,required=True,help='tree size of the signed tree head read before publishing')
    a.add_argument('--start-root',required=True,help='root hash (hex) of that signed tree head')
    args=a.parse_args(argv);need(args.publish,'explicit public publication opt-in required')
    need(args.start_size>=1 and re.fullmatch('[0-9a-f]{64}',args.start_root) is not None,'invalid starting tree head');return args

def main(argv=None):run(parse(argv))

def run(args,opener=None):
    """opener replaces the HTTPS transport (tests only); the Rekor URL never changes."""
    ev=Evidence(args.evidence);ev.set_start(args.start_size,args.start_root);done=False
    with tempfile.TemporaryDirectory() as d:
        p=Path(d);k,keys,constitution=bootstrap(p/'k.db');k.db.close();root=pub(keys['root']);k=JournalKernel(p/'k.db',constitution,root,keys['kernel']);keys['witness']=ed25519.Ed25519PrivateKey.generate();mk={n:ed25519.Ed25519PrivateKey.generate() for n in ('a','b')};pk=ec.generate_private_key(ec.SECP256R1())
        proof={'log_public':args.log_key.read_text(),'publisher_public':pem(pk.public_key()),'origin':args.origin,'signer':args.signer}
        reader=Reader(REKOR,proof);writer=Reader(REKOR,proof,pk)
        if opener is not None:reader.http=writer.http=opener
        reader.http=ev.recorder(reader.http);writer.http=ev.recorder(writer.http)
        local=sign(keys['root'],'root','v02_trust',{'version':'0.2','domain':k.p['domain'],'policy':k.policy_hash,'witness_public':pub(keys['witness'])})
        cfg=sign(keys['root'],'root','v04_trust',{'domain':k.p['domain'],'policy':k.policy_hash,'kernel_public':pub(keys['kernel']),'local':digest(local),'monitors':{n:pub(key) for n,key in mk.items()},'quorum':2,'proof':proof,'max_age':3600,'ownership':None})
        ev.public_material(proof['publisher_public'],root,local,cfg)
        Witness.provision(p/'w.db');w=Witness(p/'w.db',keys['witness'],constitution,root,local);ms={}
        for n,key in mk.items():Monitor.provision(p/(n+'.db'));ms[n]=Monitor(p/(n+'.db'),n,key,cfg['payload'],reader)
        Publisher.provision(p/'publisher.db');publisher=Publisher(p/'publisher.db',writer,lambda b:k.authenticate(b,'kernel','v04_batch'))
        def publish(b):
            ev.preimage(b)  # on disk before anything is posted
            try:uid=publisher(b)
            except BaseException:
                try:ev.bodies(publisher.db)
                except Exception:pass
                raise
            ev.bodies(publisher.db);return uid
        def wrap(gen=False):return DistributedKernel(k,local,root,constitution,w.handle,cfg,{n:m.handle for n,m in ms.items()},publish,reader,allow_genesis=gen,test_mode=True)
        try:
            h=wrap(True)
            def rpc(op,**kw):return h.handle({'op':op,'args':kw})
            c=rpc('register',request=sign(keys['generator'],'generator','register',{'domain':k.p['domain'],'artifact':blob_digest(ARTIFACT),'request_id':uuid.uuid4().hex}));dec=rpc('submit',veb=evidence(k,keys,c));auth=rpc('authorize',decision=dec,approval=approve(k,keys,dec));req={'op':'consume','args':{'authorization':auth,'request':deploy_request(k,keys,auth),'artifact_hex':ARTIFACT.hex()}};receipt=h.handle(req)
            heads=[]
            for row in k.db.execute('SELECT seq,batch,uuid FROM v04_chain ORDER BY seq'):
                batch=json.loads(row[1]);ev.preimage(batch);encoded=reader.get(row[2]);meta=reader.proofs.verify(batch,encoded)
                ev.entry(row[0],ev.last_response('GET','/api/v1/log/entries/'+row[2]),meta);heads.append({'size':meta['size'],'root':meta['root']});print(json.dumps({'seq':row[0],**meta}),flush=True)
            k.db.close();k=JournalKernel(p/'k.db',constitution,root,keys['kernel']);h=wrap();need(h.handle(req)==receipt,'restarted receipt mismatch')
            # Link the preflight's signed tree head to every head the final fetch saw.
            tree_id=args.origin.rsplit(' - ',1)[-1];linked=[ev.start]
            for head in sorted(heads,key=lambda x:x['size']):
                last=linked[-1]
                if head['size']==last['size']:need(head['root']==last['root'],'same-size split view');continue
                hashes=reader.consistency(last['size'],head['size']);consistency(last['size'],head['size'],last['root'],head['root'],hashes)
                q=urllib.parse.urlencode({'firstSize':last['size'],'lastSize':head['size'],'treeID':tree_id})
                ev.link(last,head,ev.last_response('GET','/api/v1/log/proof?'+q));linked.append(head)
            need(ev.items and all('entry' in i and 'body' in i for i in ev.items.values()),'evidence incomplete')
            ev.finish('complete');done=True
            print('EVIDENCE: kept %d preimages, bodies and entries, %d consistency proofs, %d Rekor exchanges'%(len(ev.items),len(ev.links),ev.exchanges),flush=True)
            print('TESTED: public publish, fetch, inclusion, consistency, restart and exact retry; throwaway keys, no independent hosts')
        except BaseException as e:
            if not done:
                try:ev.bodies(publisher.db)
                except Exception:pass
                ev.finish('incomplete',error=(type(e).__name__+': '+str(e))[:300])
            raise
        finally:
            k.db.close();w.db.close();publisher.db.close()
            for m in ms.values():m.db.close()
if __name__=='__main__':main()
