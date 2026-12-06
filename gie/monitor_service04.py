"""Independent monitor Unix RPC entry point; remote transport is operator-supplied.
Run under its own UID, no kernel/publisher credentials. No auto-provision on restart.
"""
import argparse, os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .poll_monitor import load
from .continuity import Monitor, trust04
from .rekor04 import Reader
from .transport import serve
from .kernel import need

def main():
    a=argparse.ArgumentParser();a.add_argument('--config-dir',type=Path,required=True);a.add_argument('--name',required=True);a.add_argument('--db',type=Path,required=True);a.add_argument('--key',type=Path,required=True);a.add_argument('--socket',type=Path,required=True);a.add_argument('--url',default='https://rekor.sigstore.dev');args=a.parse_args()
    os.umask(0o077);need(args.key.stat().st_uid==os.geteuid() and not args.key.stat().st_mode&0o077,'monitor key not owned privately by process')
    root=load(args.config_dir/'root-public.json')['public'];c=load(args.config_dir/'constitution.json');local=load(args.config_dir/'trust.json');cfg=trust04(load(args.config_dir/'distributed-trust.json'),root,c,local)
    reader=Reader(args.url,cfg['proof']);key=Ed25519PrivateKey.from_private_bytes(args.key.read_bytes());m=Monitor(args.db,args.name,key,cfg,reader)
    try:serve(args.socket,m.handle)
    finally:m.db.close()
if __name__=='__main__':main()
