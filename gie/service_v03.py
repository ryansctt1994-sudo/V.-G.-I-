"""Opt-in service entrypoints; separate administrative domains required for real independence.
No public network upload unless the external operator explicitly selects --live-rekor.
"""
import argparse,json,os,secrets,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from .kernel import Kernel,need,sign,verify,exact
from .demo import unique_pairs
from .rekor import RekorV1
from .transparency import TransparencyWitness,TransparencyKernel,config03
from .transport import serve,read_message,MAX
from .kernel import canonical,Denied
import socket

def call(path,request,timeout=10):
    data=canonical(request)+b"\n"; need(len(data)<=MAX,"message too large")
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(timeout); s.connect(str(path)); s.sendall(data)
        with s.makefile("rb") as f: response=read_message(f)
    if response.get("ok") is not True: raise Denied(response.get("error","RPC denied"))
    return response["result"]

def main():
    a=argparse.ArgumentParser(); a.add_argument('role',choices=['external','kernel','health','heartbeat']); a.add_argument('root',type=Path); a.add_argument('--genesis',action='store_true'); a.add_argument('--live-rekor',action='store_true'); a.add_argument('--rekor-url'); a.add_argument('--external-socket',type=Path); args=a.parse_args(); os.umask(0o077)
    root=args.root
    def load(n):return json.loads((root/n).read_bytes(),object_pairs_hook=unique_pairs)
    c=load('constitution.json'); r=load('root-public.json')['public']; local=load('trust.json'); ext=load('external-trust.json'); cfg=load('transparency-trust.json'); p=config03(cfg,r,c,local,ext)
    def key(role):return Ed25519PrivateKey.from_private_bytes((root/role/'key').read_bytes())
    external=args.external_socket or root/'sockets'/'external'/'rpc'
    kernel=root/'sockets'/'kernel'/'rpc'
    if args.role=='external':
        need(args.live_rekor and args.rekor_url,'explicit live publication opt-in and URL required')
        backend=RekorV1(args.rekor_url,p['proof'],load_pem_private_key((root/'external'/'publisher.pem').read_bytes(),None))
        w=TransparencyWitness(root/'external'/'db',key('external'),c,r,local,ext,cfg,backend)
        def handler(req):
            if type(req) is dict and set(req)=={'health_nonce'}:
                n=req['health_nonce']; need(type(n) is str and len(n)==64,'bad health nonce')
                return sign(w.w.key,'witness','transparency_health',{'domain':p['domain'],'nonce':n,'health':w.health()})
            return w.handle(req)
        serve(external,handler)
    elif args.role=='kernel':
        need((root/'kernel'/'db').exists() or args.genesis,'missing kernel DB')
        k=Kernel(root/'kernel'/'db',c,r,key('kernel'))
        h=TransparencyKernel(k,local,r,c,lambda q:call(root/'sockets'/'witness'/'rpc',q),ext,cfg,lambda q:call(external,q,timeout=120),allow_genesis=args.genesis)
        serve(kernel,h.handle)
    elif args.role=='health':
        n=secrets.token_hex(32); h=verify(call(external,{'health_nonce':n},timeout=120),'witness',ext['payload']['witness_public'],'transparency_health'); exact(h,'domain nonce health'); need(h['domain']==p['domain'] and h['nonce']==n,'health replay'); print(json.dumps(h['health'])); raise SystemExit(0 if h['health']['healthy'] else 1)
    else:
        req=sign(key('runtime'),'runtime','heartbeat',{'domain':p['domain'],'nonce':secrets.token_hex(32),'time':int(time.time())}); print(json.dumps(call(kernel,{'op':'heartbeat','args':{'request':req}},timeout=120)))
if __name__=='__main__':main()
