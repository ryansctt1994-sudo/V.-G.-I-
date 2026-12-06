"""Finite abstract model, not a proof of the Python code or cryptography.
Models a single candidate, one specification revision, and synchronous witness admission.
"""
from dataclasses import dataclass, replace
from collections import deque
from gie.modelcheck import check

@dataclass(frozen=True)
class State:
    phase:str='EMPTY'
    epoch:int=0
    candidate_epoch:int=-1
    local:int=1
    witness:int=1
    pending:bool=False
    halted:bool=False
    valid_evidence:bool=False
    approved:bool=False
    release:bool=False
    released_epoch:int=-1
    release_local:int=-1


def transitions(s):
    if s.halted:
        if s.local==s.witness: yield 'restart_equal',replace(s,halted=False,pending=False)
        return
    if s.pending:
        # Local commit is already durable; result cannot be returned before witnessing.
        yield 'witness_ack',replace(s,witness=s.local,pending=False,release=s.release or s.phase=='CONSUMED',released_epoch=s.epoch if s.phase=='CONSUMED' and not s.release else s.released_epoch,release_local=s.local if s.phase=='CONSUMED' and not s.release else s.release_local)
        yield 'witness_unavailable',replace(s,halted=True,pending=False)
        # Witness commits but response is lost: no result escaped.
        yield 'ack_lost',replace(s,witness=s.local,halted=True,pending=False)
        return
    if s.local!=s.witness:
        yield 'detect_divergence',replace(s,halted=True); return
    def commit(**kwargs): return replace(s,local=s.local+1,pending=True,**kwargs)
    if s.phase=='EMPTY': yield 'register',commit(phase='REGISTERED',candidate_epoch=s.epoch)
    if s.phase=='REGISTERED' and s.candidate_epoch==s.epoch: yield 'verify_valid',commit(phase='VERIFIED',valid_evidence=True)
    if s.phase=='VERIFIED' and s.candidate_epoch==s.epoch and s.valid_evidence: yield 'approve_independent',commit(phase='AUTHORIZED',approved=True)
    if s.phase=='AUTHORIZED' and s.candidate_epoch==s.epoch and s.valid_evidence and s.approved: yield 'consume_exact',commit(phase='CONSUMED')
    if s.epoch==0 and s.phase!='CONSUMED': yield 'revise_spec',commit(epoch=1)
    if s.local>1: yield 'rollback_detected',replace(s,local=s.local-1,halted=True)
    yield 'witness_offline',replace(s,halted=True)
    for invalid in ('forged_evidence','self_approval','substitute_artifact','replay_authorization','unknown_gate'):
        yield invalid,s  # Rejection; omit audit-only increments from the abstract model.


def invariants(s):
    check(not s.approved or s.valid_evidence, 'approval without verification')
    check(s.phase!='CONSUMED' or (s.approved and s.valid_evidence and s.candidate_epoch==s.epoch), 'consumption without current approval')
    check(not s.release or (s.phase=='CONSUMED' and s.released_epoch==s.candidate_epoch and s.witness>=s.release_local>=1), 'unwitnessed or stale release')
    check(not (s.pending and s.release), 'release during pending commit')


def explore():
    initial=State(); seen={initial}; queue=deque([initial]); edges=0
    while queue:
        s=queue.popleft(); invariants(s)
        for label,n in transitions(s):
            edges+=1; invariants(n)
            if n not in seen: seen.add(n); queue.append(n)
    check(any(s.release for s in seen), 'vacuous: no successful release')
    return len(seen),edges

if __name__=='__main__':
    n,e=explore(); print(f'Bounded model: {n} reachable states, {e} transitions; all four safety assertions hold.'); print('Scope: one candidate, one revision, abstract trusted cryptography, no real deployment or liveness proof.')
