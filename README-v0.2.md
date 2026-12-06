# GIE Kernel v0.2 — Witnessed reference monitor

**Status:** experimental, locally tested. Not a production security boundary or a formally verified implementation. No private signing keys are included in this archive.

The v0.1 cryptographic protocol and core state machine are retained unchanged. v0.2 is an additive hardened service wrapper, not a claim that the original direct-call API is secure when exposed to untrusted callers. Use the witnessed service path for v0.2 enforcement. The previous README, examples and logs describe v0.1 only. The inner constitution and signed envelope still deliberately use version 0.1; a separately root-signed v0.2 trust configuration binds the witness public key to the exact constitution digest. Fresh provisioning is required for the demonstrated measured-verifier policy. No automatic upgrade or in-place trust-root migration is provided.

## Quick start

Python 3.10+ on Linux, Unix sockets, and the pinned `cryptography` dependency. No model subscription or network service is needed at runtime.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m gie.model
python -m gie.demo_v02
```

The default demo runs separate processes under the same UID. **This is not an OS authority boundary.** For the actual Linux UID isolation experiment, use only a disposable Linux environment where the assigned numeric UIDs are not in use:

```sh
sudo .venv/bin/python -m gie.demo_v02 --isolated
```

The provisioning supervisor is privileged in this mode and assigns dedicated numeric UIDs for the run. Do not use these assignments on a shared production machine. The demo creates a temporary installation, generates fresh keys, starts three services, exercises the lifecycle, stops the witness to test fail-closed behavior, and cleans up. In-memory root key material exists in the provisioning process during setup; Python cannot promise secure memory erasure. No persistent root key file is produced. The supervisor itself remains trusted.

## Architecture and trust boundaries

```
 generator / specifier / approver / deployer / runtime client
                   | role-signed requests
                   v
       kernel service (kernel UID, key, SQLite)
         |                         ^
         | signed checkpoint       | signed VEB
         v                         |
 witness service               verifier service
 (witness UID, key, DB)         (verifier UID, key)
```

The verifier consumes only a kernel-signed challenge, declarative artifact bytes and the specified contract. It does not execute candidate code. It verifies challenge scope and expiry and recomputes artifact, spec, verification baseline and environment measurements, rather than trusting claimed values. It signs only its own check results. The measured environment includes selected actual source files, the Python executable, Python version and cryptography version; **not** all dependencies, the OS image, measured boot or hardware attestation. The verifier code and its measurement procedure are trusted. The sample contract is a rate-limit configuration, not an arbitrary software service.

The kernel process reads only its own private key. It authenticates signed role messages via the existing v0.1 kernel. The witness service has a separate signing key, UID and database; the kernel cannot directly rewrite that database under the demonstrated OS permissions. The root-signed v0.2 trust configuration rejects a witness key shared with another role. Role-signing clients run under separate UIDs in the isolation demo. Root, OS, Python runtime and the cryptographic library remain in the TCB.

### Witness protocol

1. Explicit provisioning creates a fresh witness database. A normal restart cannot silently create a new witness store or kernel database. An explicitly provisioned genesis is accepted only when the kernel's log contains exactly its bootstrap entry.
2. The kernel computes a signed checkpoint containing domain, exact policy digest, log sequence, log head and a canonical digest of the `meta`, `candidates`, `changes` and `objects` tables. Logs themselves are bound by the signed head.
3. Before each service request, including queries, the kernel verifies its local log and compares the exact current checkpoint against its last accepted checkpoint and a fresh signed witness receipt. Witness receipts bind a fresh 256-bit nonce. A discrepancy or failed witness call halts the service's governance path.
4. The kernel commits a transition locally. It sends the new signed checkpoint and complete new audit suffix to the independent witness. The witness verifies the kernel signature, domain, policy, sequence and chain continuity, rejects forks/replays, persists the checkpoint and signs its response.
5. Only after verifying that the witness acknowledged the exact checkpoint does the service return the operation result, including authorization and release receipts. Denials logged by the legacy kernel are witnessed as well. Malformed or unsupported RPC requests rejected before entering the legacy kernel need not create a log entry.

This is **synchronous acknowledgement, not distributed atomic commit**. A crash or outage after local commit but before remote commit may leave an unwitnessed local suffix. On restart, exact checkpoint equality is mandatory; no automated repair or acceptance of an unwitnessed suffix is implemented. If the witness committed but its reply was lost, a clean restart can proceed when both stores agree, but the caller may have lost the result. Availability is intentionally sacrificed rather than silently weakening the rule.

A privileged operator must investigate divergence outside the service, preserve both stores, identify the last mutually validated state, determine whether any deployment was actually executed, and independently authorize a documented recovery or a fresh trust domain. Do not delete witness history or reinitialize genesis to make the check pass. No recovery tool is supplied. A real deployment admission controller would additionally validate the release receipt and make the external deployment effect idempotent.

### Narrow local API

Unix stream sockets: `sockets/kernel/rpc`, `sockets/verifier/rpc`, `sockets/witness/rpc`. Messages are newline-delimited canonical JSON, at most 1 MiB per message on input, with duplicate keys rejected and timeouts. A server processes one request at a time. Mutation authority is determined by role-signed envelopes, not by a claimed client identity or the ability to connect to a socket. Socket directories are separately owned; sockets permit local clients to connect. The local transport is not TLS, and not a public network API. A malicious local client can still attempt denial of service. Read-only queries require a generator signature and nonce; query access is domain-wide, not tenant-scoped.

Kernel request shape: `{"op":"register","args":{"request":<signed register envelope>}}`. Response: `{"ok":true,"result":...}` or `{"ok":false,"error":"..."}`. The public operations are:

| Operation | Arguments |
|---|---|
| register | request |
| submit | veb |
| authorize | decision, approval |
| consume | authorization, request, artifact_hex |
| propose_spec | proposal |
| approve_spec | approval |
| outcome | report |
| query | request (signed generator query with domain, candidate, nonce) |

Verifier request: `challenge`, `artifact_hex`, `specification`. It returns a signed VEB. Witness RPC accepts only signed kernel `witness_request` messages. See `gie/demo_v02.py` for end-to-end client examples. An external caller must verify signed outputs when relying on their authenticity; generic RPC error/status and some nonprivileged results are not separately signed. No API permits executing a Python method by name, reading signing keys or overwriting policy. The direct legacy Python object remains a trusted internal API, never an untrusted client interface.

## Formal abstraction

`python -m gie.model` exhaustively explores a finite Python state model with one candidate, one spec revision, witness outage, lost acknowledgements, stale epoch and invalid actions. It checks four safety assertions and requires at least one reachable successful release. One automated test compares the normal trace with the concrete implementation; targeted adversarial tests cover other cases. The model abstracts cryptographic trust and audit-only events; it does not prove code refinement, multi-candidate concurrency, or liveness. No TLA+/Alloy model checker was run. A complete formal specification and implementation refinement mapping remain open work.

## Key ceremony and rotation (operational proposal, not implemented)

For this demo, software keys are generated by a trusted provisioning supervisor; the root key is not saved, so this installation has no rotation path. For a production ceremony:

1. Establish a quorum of independent human custodians and offline/hardware-backed root key storage. Record domain, initial constitution and trust configuration digests, independent witness endpoints and identities, and key fingerprints using an authenticated out-of-band channel.
2. Generate kernel, verifier, witness, approval and other role keys in distinct protected domains. Export public keys only. Independently compare fingerprints and validate the policy and verifier measurement before activating the root signature.
3. Pin the root public key, policy digest and witness identity outside agent-writable storage. Record the witnessed genesis and separately retain its receipt and backups.
4. To rotate keys, stop admissions, revoke or expire outstanding authorizations, validate and independently archive the last witnessed state, and have the required custodians authorize a successor policy and key set. A future migration protocol must bind the old witnessed head and epoch to the successor domain, reject rollback and prevent old authorizations from being honored. Obtain independent approval of migration evidence before reopening admission.
5. For root compromise, stop admissions immediately and use a separately established recovery authority. Do not treat a signature from a compromised root as sufficient to repair its own trust chain.

There is **no implemented online policy/key rotation, multi-party signing, HSM integration or automatic migration**. A new demo domain is not a production rotation procedure.

## Residual limitations

- Same host: UID separation blocks tested filesystem access, not host root, kernel compromise, ptrace misconfiguration, or arbitrary hostile executable code. The verifier only evaluates data. Hardware isolation, hardened sandboxing, network/capability restriction and measured full-image attestation remain deferred.
- The witness is a separately owned SQLite database, not WORM storage or a third-party transparency service. Compromising the witness host/identity, or rolling back both stores together, can defeat detection. A production installation should use separately administered durable witnesses and out-of-band retained checkpoints. The witness verifies the chain and signed digest, not the semantics of kernel state.
- Checkpointing rehashes the full log and application state per request; this is intentionally small-scale, not a high-throughput design. Single-writer assumption; the service must be the only authorized writer. External database writes between check and commit are not defended against as a concurrent privileged attack.
- The kernel can itself sign artifacts; a compromised kernel key/process can bypass its own checks or misrepresent state. The witness ensures continuity under its trust model, not correctness of every transition. There is no independent deployment gate requiring a witness co-signature on each release.
- No real deployment or rollback integration, no independently sourced production telemetry, no automatic defect classifier, no exception policy, and no in-toto/SLSA conformance claim. The custom signed envelope is retained from v0.1.
- No third-party security review or complete formal proof. All tests and model results are bounded evidence.

## Files

- `gie/kernel.py` — unchanged v0.1 core (see `README-v0.1.md`).
- `gie/hardened.py` — state digest, signed trust configuration, witness, fail-stop wrapper.
- `gie/services.py`, `gie/transport.py` — service entrypoints, measured declarative verifier, local RPC.
- `gie/demo_v02.py` — provisioning, separate-process and UID-isolated integration demonstration.
- `gie/model.py` — finite state exploration.
- `tests/test_hardened.py` — new tests; `tests/test_kernel.py` — preserved regression tests.
- `test-results-v0.2.txt`, `integration-results-v0.2.txt`, `model-results-v0.2.txt` — actual execution records.
- `examples/` and the original results files — legacy v0.1 illustrative signed artifacts, not v0.2 trust roots.
