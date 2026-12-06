# GIE Kernel v0.3 — Transparency-gated continuity (experimental)

This additive prototype preserves v0.1/v0.2 and adds a Rekor v1 adapter, an independent continuity registry, a synchronous public-log gate, restart validation, heartbeat/health operations and a bounded dual-rollback model. It is **not a production release**, a live Rekor certification, or a cryptographic proof of latestness. No public log entry was published during development. The tests use a synthetic Rekor log with real ECDSA signatures and RFC 6962 Merkle proofs. The network adapter request/response contract is exercised with a mock; real service compatibility, rate limits and latency remain unmeasured.

## Why a registry is necessary

A Merkle inclusion proof authenticates membership in a signed tree. It cannot prove that an entry is the latest GIE checkpoint for a principal. Rekor v1's optional search index is not a complete authenticated map; absence of a search result proves nothing. Rekor v2 does not provide the same search API. This prototype therefore uses a third, independently administered, durable continuity registry with a pinned signing key. Its nonce-bound receipt identifies the latest checkpoint, and it retrieves the corresponding Rekor entry on each status request. The kernel checks the receipt and verifies the proof independently. The external registry is trusted for latestness and cannot be under the local kernel/witness operator's rollback authority. An inclusion proof is not a consistency proof: this prototype pins a single Rekor log key and shard origin, checks same-size forks and nondecreasing tree size relative to the stored entry, but does not verify cross-size Merkle consistency proofs or detect split views. A production log monitor/mirror must verify append-only consistency and gossip signed tree heads.

## Protocol

1. Root signs v0.3 configuration binding policy, domain, both witness configurations, pinned log public key, publisher public key, checkpoint origin, signer name, and silence bound. Role keys remain distinct.
2. On startup and before every operation, compare the local checkpoint with both witnesses. The independent registry retrieves its latest anchored entry by exact UUID and verifies it. The kernel verifies both witnesses' fresh nonce-bound responses and the proof. No auto-bootstrap on ordinary restart.
3. The original kernel commits the operation; the local witness validates the audit extension; the external registry validates the same extension and commits its head. It publishes a hashedrekord over the canonical signed checkpoint (hash only plus publisher public key/signature in the public log), requires a valid proof and stores that proof before responding.
4. Kernel validates exact checkpoint equality, independently verifies the proof, then returns the original operation result. All changed checkpoints, including denials and genesis, are gated in this deliberately conservative prototype. Consumption and specification activation therefore cannot return success before inclusion. Reads do not append new public entries. A crash between commits may halt the protocol indefinitely pending manual recovery. The legacy release receipt is unchanged; a real deployment gate must exclusively use the v0.3 path and must not accept legacy receipts alone.
5. The runtime principal may submit a signed timestamped, nonce-bearing heartbeat (replay checked). It creates a new audit checkpoint and therefore a public anchor. The external registry checks elapsed time since the most recent anchored transition, including heartbeats. A separately scheduled health probe returns unhealthy on silence or failed log retrieval. If the silence limit is exceeded, operations halt until explicit operator recovery (not implemented). A scheduler/alert receiver must be installed separately; this code does not schedule itself.

Public transparency is an explicit opt-in. Never publish sensitive artifacts. Rekor receives the SHA-256 of the signed checkpoint, the public publisher key, signature, time and log metadata. The checkpoint preimage (domain, sequence, state/log digest and kernel signature) stays with the participants. Public timing and publisher-key linkage remain visible; a monitor without access to the checkpoint preimages cannot interpret the sequence. The external registry must retain them. OpenTimestamps is deferred; asynchronous timestamping cannot gate deployment or prove latestness.

## Run locally (no network)

Python 3.10+; dependencies unchanged. From this directory:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m gie.model_transparency
```

Run just v0.3 tests using `python -m unittest discover -s tests -p test_transparency.py -v`. `test_dual_rollback` backs up the kernel and local witness SQLite databases at AUTHORIZED, consumes an authorization, restores both backups, and confirms v0.3 restart is denied even though the local stores match exactly. `test_publication_failure_after_commit`, `test_promise_not_inclusion`, and `test_spec_activation_gated` establish that committed local changes cannot return success when the anchor is unavailable. `test_adapter_v1_request_and_lookup` tests the adapter's request contract without a real HTTP connection. See `test-results-v0.3.txt` and `model-results-v0.3.txt`.

The old v0.2 Linux integration results are historical, not a rerun of v0.3 process isolation. The new tests co-locate fixture keys and processes; do not treat them as a security boundary. Existing `gie.demo_v02` remains a separate legacy demonstration.

## Opt-in live integration (operator provisioning required; untested)

`gie.service_v03` provides Unix socket entrypoints for the kernel and external registry and a signed health probe. The existing v0.2 verifier and local witness services remain unchanged. The supplied adapter supports **Rekor v1** hashedrekord 0.0.1, one pinned ECDSA P-256 log key and one pinned shard origin. Verify your server's compatibility and keys out of band (e.g., trusted Sigstore root material and operator-verified shard metadata), not by trusting the server's own publicKey endpoint. Log key/shard rotation is not supported. No test key or private credential is shipped.

For an isolated test environment, provision a new v0.2 domain as described in README-v0.2.md. Before discarding the root key, create a separate Ed25519 external witness identity and P-256 publisher key; provision an independent external registry DB with `TransparencyWitness.provision(path)`. Sign these additional configuration documents using `gie.kernel.sign`:

```python
# root_key is offline; local_cfg and constitution are existing signed documents.
external_cfg = sign(root_key, 'root', 'v02_trust', {
    'version': '0.2', 'domain': constitution['payload']['domain'],
    'policy': digest(constitution), 'witness_public': pub(external_key)})
cfg = sign(root_key, 'root', 'v03_trust', {
    'version': '0.3', 'domain': constitution['payload']['domain'],
    'policy': digest(constitution), 'local': digest(local_cfg),
    'external': digest(external_cfg), 'max_silence': 300,
    'proof': {'log_public': pinned_log_pem, 'publisher_public': publisher_pem,
              'origin': pinned_checkpoint_origin, 'signer': pinned_signer_name}})
```

Save canonical signed JSON as `external-trust.json`, `transparency-trust.json`; existing `constitution.json`, `trust.json`, `root-public.json` remain required. Place raw 32-byte Ed25519 private key in `external/key`, and PEM private P-256 publisher key in `external/publisher.pem`, only in the external domain. Restrict the directories to their respective UIDs, and create protected socket directories (`sockets/external`, `sockets/kernel`, etc.). In separate terminals, with the corresponding protected service identities:

```sh
python -m gie.services witness /path/to/root
python -m gie.services verifier /path/to/root
python -m gie.service_v03 external /path/to/external-root --live-rekor --rekor-url https://YOUR-VERIFIED-REKOR-V1
python -m gie.service_v03 kernel /path/to/root --genesis --external-socket /path/to/external/rpc
```

Remove `--genesis` on normal restart. The external root needs public config and external keys only, no kernel/agent keys. The socket example is a local prototype, not independent administrative hosting. Production requires mutually authenticated bounded remote transport, distinct hosts/operators, independent backups, anti-rollback storage, independent scheduling and restricted service access. The CLI accepts a Unix-socket path, not a remote HTTPS registry endpoint; adapt the `external_call` interface for independently controlled networking. The Rekor URL itself is an operator input; cryptographic identities are pinned. The generic RPC limit is 1 MiB; full chain extensions and repeated verification are not optimized. Do not use the legacy v0.2 entrypoint as an alternate deployment path.

From a protected runtime process, schedule `python -m gie.service_v03 heartbeat /path/to/root` more frequently than the silence bound; from an independent monitor schedule `python -m gie.service_v03 health /path/to/public-config-root --external-socket /path/to/external/rpc`, alert on nonzero exit, timeout or missing run. The monitor needs public config only. No public service calls are made by default; explicit `--live-rekor` is required. Use a private test Rekor instance first. Network deadlines are bounded per request, not a measured service-level objective. No automatic retry/recovery after ambiguous POST errors or shard rotation.

## Trust and failure boundaries

- The third registry is a freshness authority, not an oracle of truth. Dual local rollback is rejected if the independent registry retains the newer head. If **all three** state stores roll back together, previously valid inclusion proofs may still pass: there is no proof of latestness from inclusion alone. A production independent monitor with durable verified log-derived head, complete publisher scanning or authenticated append-only index, gossip and externally retained checkpoints is required to eliminate that remaining assumption. Registry compromise, public log equivocation and key compromise are not solved.
- Fail-closed prioritizes safety over availability. Partial commits are retained, not guessed away. Even when no result escapes, the local DB may contain CONSUMED or a new specification epoch. A later restart refuses mismatched/unanchored states; if all stores committed but the response was lost, restart may proceed but no receipt is automatically reissued. No distributed transaction, rollback recovery, deployment orchestrator, or semantic verifier independence proof is provided.
- Existing kernel methods and v0.2 services remain available for compatibility. Deployment infrastructure must prevent bypass and reject unanchored/legacy approvals. This package cannot enforce that external production policy.
- All writes are anchored for simplicity and strict continuity. Untrusted clients can generate denial logs and hence cost/availability pressure. Production needs authenticated ingress, quota controls, bounded storage, checkpoint batching policy, and explicit heartbeat semantics. No public service should be flooded by these tests.
- Signatures and Merkle paths are verified using restricted custom parsing and cryptography. This is not audited Sigstore client code. The adapter requires the signed entry timestamp as well as the signed tree checkpoint and proof; rejects unsupported entry types, origins and missing proof. It does not support duplicate-upload conflict recovery, multiple shards, key rotation or consistency proofs. Use a pinned, audited Sigstore verification implementation for production.
- No real Rekor upload or read, no new process-isolation test, no live network integration and no formal refinement proof were performed. The bounded model explores one already-authorized candidate and assumes an unrewindable third registry.

## References used for the adapter

- https://docs.sigstore.dev/logging/cli/
- https://github.com/sigstore/rekor/blob/main/openapi.yaml
- https://github.com/sigstore/architecture-docs/blob/main/rekor-spec.md
- https://github.com/sigstore/rekor/blob/main/pkg/util/signed_note.go
- https://github.com/sigstore/rekor/blob/main/pkg/util/checkpoint.go
- https://github.com/sigstore/rekor-tiles/blob/main/CLIENTS.md
