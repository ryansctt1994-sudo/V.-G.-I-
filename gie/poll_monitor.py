"""Scheduled independent auditor. Rekor v1 index discovery is advisory.
Not a replacement for the live nonce-bound, all-monitor write quorum.
"""
import argparse, json, os, secrets, urllib.request
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .kernel import canonical, digest, need, exact
from .continuity import Monitor, trust04
from .rekor import b64, un64
from .rekor04 import Reader
from .demo import unique_pairs


def poll(monitor,reader,feed):
    """Public feed provides signed preimages: hashedrekord contains only digest.
    Fetch discovered publisher entries and reject unknown preimages or forks.
    No claim of full discovery from a potentially incomplete index.
    """
    need(type(feed) is list and len(feed)<=10000,'invalid or oversized feed')
    known={}
    for rec in feed:
        exact(rec,'batch uuid'); uid=rec['uuid']; need(uid not in known,'duplicate feed entry'); known[uid]=rec['batch']
    old={json.loads(row[1])['uuid']:json.loads(row[0]) for row in monitor.db.execute('SELECT batch,meta FROM chain')}
    for uid,b in old.items():
        if uid in known:need(known[uid]==b,'historical preimage replaced')
        else:known[uid]=b
    # Search is discovery, not proof of absence. New unknown entries halt the auditor.
    ids=reader.search({'publicKey':{'format':'x509','content':b64(monitor.cfg['proof']['publisher_public'].encode())}})
    need(type(ids) is list and len(ids)<=10000,'invalid search response')
    for uid in ids:
        need(uid in known,'publisher entry missing signed preimage: '+str(uid)[:80])
        monitor.proofs.verify(known[uid],reader.get(uid))
    for uid,b in sorted(known.items(),key=lambda x:x[1]['payload']['seq']):monitor.observe(b,uid)
    return monitor.status(secrets.token_hex(32))


def load(p):return json.loads(Path(p).read_bytes(),object_pairs_hook=unique_pairs)

def main():
    a=argparse.ArgumentParser();a.add_argument('--config-dir',type=Path,required=True);a.add_argument('--name',required=True);a.add_argument('--db',type=Path,required=True);a.add_argument('--feed',required=True);a.add_argument('--output',type=Path,required=True);a.add_argument('--init',action='store_true');a.add_argument('--url',default='https://rekor.sigstore.dev');args=a.parse_args()
    root=load(args.config_dir/'root-public.json')['public']; c=load(args.config_dir/'constitution.json'); local=load(args.config_dir/'trust.json'); cfg=trust04(load(args.config_dir/'distributed-trust.json'),root,c,local)
    key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.environ['GIE_MONITOR_KEY_HEX'])); reader=Reader(args.url,cfg['proof']);
    if args.init:Monitor.provision(args.db)
    m=Monitor(args.db,args.name,key,cfg,reader)
    try:
        if args.feed.startswith('https://'):
            with urllib.request.urlopen(args.feed,timeout=30) as f:raw=f.read(8*1024*1024+1)
            need(len(raw)<=8*1024*1024,'feed too large');feed=json.loads(raw,object_pairs_hook=unique_pairs)
        else:feed=load(args.feed)
        result=poll(m,reader,feed);args.output.write_bytes(canonical(result)+b'\n');print('observed sequence',result['payload']['seq'])
    finally:m.db.close()
if __name__=='__main__':main()
