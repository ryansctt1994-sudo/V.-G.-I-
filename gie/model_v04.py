"""Bounded executable abstraction, not a proof of Python/SQLite/network code.
One authorized artifact, one external consumption, at most one destructive rollback,
two enrolled monitors, one pinned append-only log. IDs encode exact chain hashes.
"""
from dataclasses import dataclass, replace
from collections import deque
from gie.modelcheck import check

# phase: 0 authorized, 1 prepared, 2 local, 3 witness, 4 included,
# 5 monitor A, 6 monitor B, 7 finalized, 8 result delivered.
@dataclass(frozen=True)
class State:
    phase:int=0
    branch:int=1
    a:int=0
    b:int=0
    log:int=0          # bitset of included branches; cannot be rolled back
    released:int=0     # distinct finalized/returned releases across history
    running:bool=True
    online:bool=True
    reach:int=3        # monitor reachability bitmask
    compromised:int=0 # monitor compromise mask
    rolled:bool=False


def steps(s,allow_both=False):
    def move(label,**kw):return label,replace(s,**kw)
    # Environment can change availability; authenticated status is required.
    yield move('rekor outage' if s.online else 'rekor restored',online=not s.online)
    for r in (0,1,2,3):
        if r!=s.reach:yield move('reachability '+str(r),reach=r)
    for bit in (1,2):
        c=s.compromised|bit
        if c!=s.compromised and (allow_both or c!=3):yield move('compromise monitor '+str(bit),compromised=c)
    if s.running:yield move('crash',running=False)
    # Restart can resume known pending branch, never silently replace history.
    # Each honest reachable monitor must agree with committed/pending prefix.
    def agrees(h):return h==0 or (s.phase>=2 and h==s.branch)
    quorum=s.reach==3 and s.online
    honest_agree=all(agrees(h) for h,bit in ((s.a,1),(s.b,2)) if not s.compromised&bit)
    if not s.running and quorum and honest_agree:yield move('restart',running=True)
    # Triple rollback restores kernel, witness, publisher cache; independent log persists.
    # A compromised monitor can suppress its old head. Honest retained heads survive.
    if not s.rolled and s.phase>=4:
        yield move('triple rollback',phase=0,branch=2,a=0 if s.compromised&1 else s.a,b=0 if s.compromised&2 else s.b,running=False,rolled=True)
    if not (s.running and quorum and honest_agree):return
    if s.phase==0:yield move('intent',phase=1)
    elif s.phase==1:yield move('local commit',phase=2)
    elif s.phase==2:yield move('witness',phase=3)
    elif s.phase==3:yield move('inclusion',phase=4,log=s.log|(1<<(s.branch-1)))
    elif s.phase==4:yield move('monitor a',phase=5,a=s.branch)
    elif s.phase==5:yield move('monitor b',phase=6,b=s.branch)
    elif s.phase==6:yield move('final commit',phase=7)
    elif s.phase==7:yield move('return release',phase=8,released=s.released+1)
    # Retrying an exact delivered request is observationally identical (no new release).
    # Gap, fork, repeated sequence with different digest, unauthorized changes:
    # honest monitors have no accepting transition for those inputs.


def explore(allow_both=False):
    initial=State(); seen={initial}; edges=0; q=deque([initial]); parents={}; bad=[]; reverse={}; first=None
    while q:
        s=q.popleft()
        if s.released>1 and first is None:first=s
        # Delivery requires inclusion. A rollback may discard local phase, not history.
        if s.phase>=7 and not (s.log&(1<<(s.branch-1)) and s.a==s.b==s.branch):bad.append(('unwitnessed finalization',s))
        if s.released>1:bad.append(('double release',s))
        for label,t in steps(s,allow_both):
            edges+=1;reverse.setdefault(t,[]).append(s)
            if t not in seen:seen.add(t);parents[t]=(s,label);q.append(t)
    # Conditional recoverability: for committed, not rolled, no-compromise states,
    # if infrastructure eventually recovers, a path to delivery exists.
    reachable={s for s in seen if s.phase==8 and s.released==1}; todo=deque(reachable)
    while todo:
        t=todo.popleft()
        for s in reverse.get(t,[]):
            if s not in reachable:reachable.add(s);todo.append(s)
    required={s for s in seen if 2<=s.phase<=7 and not s.rolled and s.compromised==0}
    lost=required-reachable
    trace=[]
    while first in parents:
        s,label=parents[first];trace.append(label);first=s
    return {'states':len(seen),'transitions':edges,'violations':len(bad),'double_release_states':sum(s.released>1 for s in seen),'conditional_recovery_states':len(required),'unrecoverable':len(lost),'counterexample':list(reversed(trace))}

# Trace refinement: each supplied projection is an actual durable observation.
# Compare to a permitted model path, allowing unobserved internal monitor steps.
# Outage/rollback/denial trace observations are asserted separately in tests.
def projection(s):return (s.phase,s.a,s.b,bool(s.log&(1<<(s.branch-1))))
def replay(projections):
    candidates={State()}
    for obs in projections:
        nxt=set(); q=deque(candidates); visited=set(candidates)
        while q:
            s=q.popleft()
            if projection(s)==obs:nxt.add(s);continue
            for label,t in steps(s):
                if label in ('crash','restart','intent','local commit','witness','inclusion','monitor a','monitor b','final commit','return release') and t not in visited:
                    visited.add(t);q.append(t)
        if not nxt:return False
        candidates=nxt
    return bool(candidates)

def main():
    import json
    honest=explore(); bad=explore(True)
    print('MODELED: 2-of-2; at least one monitor honest, log append-only, one rollback, one authorized artifact')
    print(json.dumps(honest,indent=2));check(honest['violations']==0 and honest['unrecoverable']==0,'honest-monitor model has violations or unrecoverable states')
    print('MODELED: both monitors may be compromised; expected counterexample')
    print(json.dumps(bad,indent=2));check(bad['double_release_states']>0,'expected all-compromised counterexample not found')
    print('MODELED: conditional recoverability is existential under restored services and retained local journal; not unconditional liveness.')

if __name__=='__main__':
    main()
