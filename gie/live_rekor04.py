"""Explicit opt-in public smoke test. Publishes throwaway commitments only.
Requires independently obtained pinned Rekor v1 log public key and shard origin.
"""
import argparse, tempfile, uuid, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from .kernel import sign,pub,digest,blob_digest,need
from .demo import bootstrap,ARTIFACT,evidence,approve,deploy_request
from .hardened import Witness
from .continuity import Monitor
from .distributed import DistributedKernel,JournalKernel
from .rekor import pem
from .rekor04 import Reader,Publisher

def main():
    a=argparse.ArgumentParser();a.add_argument('--log-key',type=Path,required=True);a.add_argument('--origin',required=True);a.add_argument('--signer',required=True);a.add_argument('--publish',action='store_true');args=a.parse_args();need(args.publish,'explicit public publication opt-in required')
    with tempfile.TemporaryDirectory() as d:
        p=Path(d);k,keys,constitution=bootstrap(p/'k.db');k.db.close();root=pub(keys['root']);k=JournalKernel(p/'k.db',constitution,root,keys['kernel']);keys['witness']=ed25519.Ed25519PrivateKey.generate();mk={n:ed25519.Ed25519PrivateKey.generate() for n in ('a','b')};pk=ec.generate_private_key(ec.SECP256R1())
        proof={'log_public':args.log_key.read_text(),'publisher_public':pem(pk.public_key()),'origin':args.origin,'signer':args.signer}
        reader=Reader('https://rekor.sigstore.dev',proof);writer=Reader('https://rekor.sigstore.dev',proof,pk)
        local=sign(keys['root'],'root','v02_trust',{'version':'0.2','domain':k.p['domain'],'policy':k.policy_hash,'witness_public':pub(keys['witness'])})
        cfg=sign(keys['root'],'root','v04_trust',{'domain':k.p['domain'],'policy':k.policy_hash,'kernel_public':pub(keys['kernel']),'local':digest(local),'monitors':{n:pub(key) for n,key in mk.items()},'quorum':2,'proof':proof,'max_age':3600,'ownership':None})
        Witness.provision(p/'w.db');w=Witness(p/'w.db',keys['witness'],constitution,root,local);ms={}
        for n,key in mk.items():Monitor.provision(p/(n+'.db'));ms[n]=Monitor(p/(n+'.db'),n,key,cfg['payload'],reader)
        Publisher.provision(p/'publisher.db');publisher=Publisher(p/'publisher.db',writer,lambda b:k.authenticate(b,'kernel','v04_batch'))
        def wrap(gen=False):return DistributedKernel(k,local,root,constitution,w.handle,cfg,{n:m.handle for n,m in ms.items()},publisher,reader,allow_genesis=gen,test_mode=True)
        h=wrap(True)
        def rpc(op,**kw):return h.handle({'op':op,'args':kw})
        c=rpc('register',request=sign(keys['generator'],'generator','register',{'domain':k.p['domain'],'artifact':blob_digest(ARTIFACT),'request_id':uuid.uuid4().hex}));dec=rpc('submit',veb=evidence(k,keys,c));auth=rpc('authorize',decision=dec,approval=approve(k,keys,dec));req={'op':'consume','args':{'authorization':auth,'request':deploy_request(k,keys,auth),'artifact_hex':ARTIFACT.hex()}};receipt=h.handle(req)
        for row in k.db.execute('SELECT seq,batch,uuid FROM v04_chain ORDER BY seq'):
            meta=reader.proofs.verify(json.loads(row[1]),reader.get(row[2]));print(json.dumps({'seq':row[0],**meta}),flush=True)
        k.db.close();k=JournalKernel(p/'k.db',constitution,root,keys['kernel']);h=wrap();need(h.handle(req)==receipt,'restarted receipt mismatch');print('TESTED: public publish, fetch, inclusion, consistency, restart and exact retry; throwaway keys, no independent hosts')
        k.db.close();w.db.close();publisher.db.close()
        for m in ms.values():m.db.close()
if __name__=='__main__':main()
