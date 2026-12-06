# Governed Intelligence Engineering (GIE) Kernel v0.1

An executable, local reference monitor for the GIE dual-plane protocol. Experimental software; not a production security boundary or an established standard. No cloud service, deployment target, repository credentials or external service required.

## Run

Python 3.10+; tested on Python 3.13.5 with cryptography 46.0.4.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m gie.demo
```

Optional Linux-only process/UID access-control demonstration (requires root in a disposable Linux environment, not a production host): `sudo .venv/bin/python -m gie.isolation`. It executes only the supplied trusted probes and verifier. It is not a sandbox for adversarial executable code. UID 65533 and 65534 are used as local test identities. The generator probe cannot read verifier key or governance database, nor append to policy or verification source. The separately running verifier signs an actual result. Do not run arbitrary agent code as root.

## Design decisions

- Standalone Python library with authenticated message interfaces; no HTTP server. No OPA dependency: closed-world Python predicates make the minimal policy easy to inspect. No claim of in-toto/SLSA conformance; an equivalent-purpose custom, domain-separated Ed25519 envelope binds data to role and message type.
- Root signs a constitution with ten invariant statements, exact role permissions, six external principal keys plus kernel key, baseline digests, required check names, domain, and TTL. Root public key must be supplied via a trusted channel. Only one active root-signed policy is accepted for an initialized database. Root and role keys must differ.
- Demo artifact: declarative JSON rate-limit configuration. The verifier actually checks exact schema, bounds, and authentication. It hashes observed artifact bytes, specification, verifier source, and environment descriptor rather than copying expected values from the challenge. No arbitrary artifact code runs.
- Specification revision requires separately signed proposal and approval; verification baseline is fixed for the lifetime of this kernel policy. Revision advances epoch, invalidating outstanding decisions and authorizations. The kernel stores approved specification digests, not semantic approval of their contents.
- Outcome feedback: an independently signed aligned/mismatch report can advance a consumed candidate to OUTCOME_ALIGNED or CONTAINMENT_REQUIRED. Mismatch is triage-required, not proof of a specification defect. No automatic rollback or actual deployment is implemented.

## Protocol

```
root-signed constitution + pinned root public key
                     |
 signed generator registration -> REGISTERED (kernel-signed challenge)
 signed verifier VEB          -> VERIFIED (kernel-signed decision)
 signed independent approval   -> AUTHORIZED (kernel-signed authorization)
 signed deployer request + exact artifact bytes -> CONSUMED (release receipt)
 signed runtime outcome        -> OUTCOME_ALIGNED | CONTAINMENT_REQUIRED
```

Registration, evidence, approval and consumption are transactionally checked. A rejected request leaves the previous state intact and records a denial where storage is available. No state transition is granted for a missing or indeterminate check. Expiry is measured against a trusted local clock. A release receipt means the kernel consumed a one-use authorization, not that any workload was actually installed. A real deployer must be the exclusive deployment path and must deploy the exact verified bytes atomically or use an idempotent reconciliation protocol. Never treat `query_state` alone as permission to deploy.

API methods: `register_candidate`, `submit_candidate`, `authorize_deployment`, `consume_authorization`, `propose_spec_change`, `approve_spec_change`, `report_outcome`, `query_state`, `checkpoint`, `verify_checkpoint`. Inspect `gie/kernel.py` and `gie/demo.py` for exact signatures. `Denied` indicates an unsuccessful request; unexpected I/O or process errors must also be handled as denial by callers. No network endpoint is exposed.

## Envelope format and evidence

Signed envelopes have exactly `principal`, `kind`, `payload`, `signature`. Ed25519 signs `b'GIE-v0.1\x00' + canonical(body)`, where `body` includes the first three fields; the signature and public keys are hexadecimal. Canonicalization uses sorted compact ASCII JSON with only integers, booleans, null, ASCII strings, arrays and objects; it is a local protocol, not RFC 8785. The Python interface expects already parsed objects; future network parsers must reject duplicate keys, impose size limits, and validate types before dispatch. SHA-256 identifiers have prefix `sha256:`. Artifact digest covers raw bytes; object digest covers canonical JSON. Signed sample artifacts in `examples/` are historical illustrations, not reusable deployment tokens. `examples/veb.schema.json` documents the shape; the actual enforcement is stricter and includes signature, state, exact digest binding, freshness and dynamically required checks.

The signed challenge binds candidate identity, artifact digest, specification digest, epoch, policy digest, verifier baseline, environment descriptor and expiry. The VEB binds the challenge, observed digests, exact check outcomes, evidence digest and residual-risk declarations. Approval signs the decision digest and the exact risk list. Kernel authorization binds these objects and may be consumed once only, for the exact artifact bytes, by the deployer role.

The demo hashes a summary report; full independently stored raw tool logs and their retention/availability validation are not implemented. A verifier's trusted signature proves who signed, not whether the assertions are true. A compromised verifier can lie, including about the environment. A trusted role holder can omit a risk or issue a bad approval; this prototype does not solve collusion or semantic completeness.

## Constitutional conformance status

| Invariant | Prototype status |
|---|---|
| 001 | Distinct generator, verifier, approver, deployer public keys; no generator-only approval. |
| 002 | Spec change requires two roles; policy and verification baseline frozen. |
| 003 | Mandatory checks, expiry, stale epoch, invalid signatures deny. |
| 004 | Spec and policy bound to candidate, evidence, authorization. |
| 005 | Online policy replacement refused; root rotation / policy evolution not implemented. |
| 006 | Signed runtime mismatch transitions to containment-required; execution of rollback external. |
| 007 | No exception mechanism; mandatory gates cannot be waived. Residual risk explicitly accepted. |
| 008 | Verifier identity and declared environment checked; UID demo; measured isolated builds not implemented. |
| 009 | Byte-level digest check and atomic single-use authorization consumption. |
| 010 | Test suite and signed audit log provided; independent external security audit not performed. |

## TCB and deployment limitations

The TCB is the host OS and privileges, Python runtime, cryptography library, kernel code, SQLite storage, trusted clock, pinned root public key, kernel signing key and authorized verification/approval/deployment/runtime principals. In the basic demo all keys are in one process; no actual isolation there. The optional Linux demo separates generator and verifier UIDs and protects specific files; privileged bootstrap still temporarily handles all keys, and root can bypass filesystem permissions. It is not hardened against host compromise, arbitrary code execution, side channels or networking attacks. Distinct keys are not proof of distinct people or administrative domains. Root provisioning, hardware-backed keys, multi-party offline ceremony and rotation remain future work.

SQLite transactions serialize transitions; log events are signed and hash-linked, not physically append-only. An independently retained signed checkpoint can detect truncation/forks relative to that checkpoint. Without an external witness, tail truncation and full database rollback may go undetected; direct database writes can also bypass state integrity. Checkpoints must be retained outside the kernel's control, verified on restart and checked before privileged operations in a production system. This implementation does not require an external checkpoint for every transition, and cannot protect against a compromised TCB. The audit log is not an independently attested transparency service. The archived signed VEB and approvals are held locally; independent durable evidence storage is not implemented.

No production deployment credentials should be given to the generator. Before production: external service with authenticated bounded API, isolated untrusted-code verifier with separate signer and measured image, external witness / state integrity, secure key rotation, trusted monotonic time, complete evidence retention, fail-closed deployment admission with digest pinning, independent telemetry and containment, and independent security review. See test-results.txt, demo-results.txt, isolation-results.txt for actual local runs. The tests are finite examples, not proof of security.
