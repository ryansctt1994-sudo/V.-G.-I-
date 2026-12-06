"""Bounded model of dual rollback, external inclusion and crash/lost ACK."""
from dataclasses import dataclass,replace
from collections import deque
from gie.modelcheck import check
@dataclass(frozen=True)
class State:
    local:int=1       # 1 = independently authorized, 2 = consumed
    witness:int=1
    external:int=1
    pending:bool=False
    halted:bool=False
    releases:int=0

def transitions(s):
    if s.halted:
        if s.local==s.witness==s.external: yield 'restart_exact',replace(s,halted=False,pending=False)
        return
    if s.local!=s.witness or (not s.pending and s.local!=s.external):
        yield 'detect_divergence',replace(s,halted=True,pending=False); return
    if s.pending:
        yield 'included_and_ack',replace(s,external=s.local,pending=False,releases=s.releases+1)
        yield 'publication_failure',replace(s,halted=True,pending=False)
        yield 'included_ack_lost',replace(s,external=s.local,halted=True,pending=False)
        return
    if s.local==1: yield 'consume_local_and_witness',replace(s,local=2,witness=2,pending=True)
    if s.local==2: yield 'dual_rollback',replace(s,local=1,witness=1)
    yield 'external_unavailable',replace(s,halted=True)

def explore():
    s=State(); queue=deque([s]); seen={s}; edges=0; rollback=False
    while queue:
        s=queue.popleft()
        check(s.releases<=1, 'duplicate release')
        check(not s.releases or s.external==2, 'release without external inclusion')
        for label,n in transitions(s):
            edges+=1
            if label=='dual_rollback' and s.releases: rollback=True; check(n.external==2 and n.local==1, 'dual rollback lost external inclusion')
            if n not in seen: seen.add(n); queue.append(n)
    check(rollback and any(s.releases==1 for s in seen), 'vacuous: dual rollback after release never reached')
    return len(seen),edges
if __name__=='__main__':
    n,e=explore();print(f'{n} reachable states, {e} transitions; no duplicate release or release without inclusion; dual rollback reachable and blocked.')
    print('Assumes external registry cannot be rolled back. If all three stores return to authorization state, old inclusion alone cannot exclude a second release.')
