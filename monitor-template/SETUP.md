# PROPOSED deployment: scheduled independent auditor

This workflow has not been deployed to GitHub. The polling core is locally tested.
The repository must belong to an independent administrator; the GIE operator must
not have write, Actions-secret, branch-rule, billing, or organization-owner access.
The cron auditor is supplemental, **not** one of the synchronous nonce-bound quorum
endpoints without a separately deployed online bridge. GitHub cron is not a deadline
or availability guarantee.

1. The independent admin creates a dedicated repository. Copy `gie/`,
   `requirements.txt`, and `.github/workflows/continuity.yml` from this package.
   Review source and pin a reviewed dependency artifact/hash, runner image, and action
   commit. The example checkout SHA is pinned; dependency supply-chain hardening is
   an operator responsibility. Restrict branch changes and force-pushes.
2. Generate a dedicated Ed25519 key offline, e.g. `python -c 'from
   cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K;
   k=K.generate(); print(k.private_bytes_raw().hex()); print(k.public_key().public_bytes_raw().hex())'`.
   Do not place the private key in Git or the operator's repository. Enroll only the
   public key via root-signed trust; keep secret in `GIE_MONITOR_KEY_HEX`.
3. Copy root-pinned public `constitution.json`, `root-public.json`, `trust.json`,
   `distributed-trust.json` into `public-config/`. Set repository variables
   `GIE_MONITOR_NAME` and `GIE_FEED` to the monitor identity and HTTPS public
   preimage feed URL. Never point to secrets or private artifact bytes.
4. Explicitly initialize durable state on the independent admin's machine with
   `python -c 'from gie.continuity import Monitor; Monitor.provision("monitor-state.db")'`.
   Commit the empty state before enabling Actions. Never auto-create missing state
   in cron. Back up witnessed state independently; a deleted/rolled-back monitor
   repository is a compromise, not routine recovery.
5. The public preimage feed is a JSON list of `{ "batch": <signed batch>, "uuid":
   "<Rekor UUID>" }`. Each entry binds all checkpoint metadata via hashedrekord
   SHA-256. Keep historical preimages available. Configure a separate live
   monitor service for the synchronous quorum; do not share its signing key with a
   cron job running against a divergent state store. For a supplemental auditor,
   provision a dedicated monitoring identity/config and use the same pinned publisher
   and root; do not count its reports as live acknowledgements.
6. Start workflow manually; verify signed status and state commit. Configure an
   independent watcher to alert on absent updates, failed workflow runs, missing
   preimages, unexpected publisher entries and age above a chosen threshold (e.g.
   90 minutes for a 30-minute schedule). Set the supplemental monitor's root-pinned
   max_age consistently with that schedule. For the live quorum use the much shorter
   bound in the kernel config. The example intentionally needs only its own signing
   secret; GitHub supplies the repository-scoped GITHUB_TOKEN for state commits.
7. Protect the runner and secret access from untrusted pull requests. Never run this
   workflow on pull_request or pull_request_target. A compromised repository admin
   can still rewrite its history; independent retention is necessary.

The index endpoint is deprecated and may omit entries. Polling checks returned IDs,
fetches inclusion proofs and checks append-only consistency, but does not establish
complete publisher history. Use synchronous all-monitor acknowledgement before
releasing anything; complete log tailing or independent mirroring remains proposed.
