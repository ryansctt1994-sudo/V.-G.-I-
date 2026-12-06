"""Export committed public checkpoint preimages only; operator hosts the result.
No keys, artifact bytes, user data, or verification logs are exported.
"""
import argparse, sqlite3, json
from pathlib import Path
from .kernel import canonical

def main():
    a=argparse.ArgumentParser();a.add_argument('db',type=Path);args=a.parse_args()
    with sqlite3.connect('file:'+str(args.db.resolve())+'?mode=ro',uri=True) as db:
        data=[{'batch':json.loads(r[0]),'uuid':r[1]} for r in db.execute('SELECT batch,uuid FROM v04_chain ORDER BY seq')]
    print(canonical(data).decode())
if __name__=='__main__':main()
