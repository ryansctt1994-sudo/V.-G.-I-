# Independent check of public Rekor entries

`verify_rekor_entries.py` fetches hashedrekord entries from the public Rekor
(v1) log by UUID and checks them against a Rekor log key you trust. It imports
nothing from this repository and shares no code with `gie/` or
`evidence/verify_live_rekor.py`.

Labels: **TESTED** means exercised by `test_verify_rekor_entries.py` (offline,
against a synthetic RFC 6962 log). **PROPOSED** means not yet run live.

```sh
python -I tools/rekor_entry_check/verify_rekor_entries.py verify OUT_DIR \
  --claims tools/rekor_entry_check/run4-claims.json \
  [--log-key rekor-key-from-sigstore.pem]
```

**TESTED** checks, per entry: the response is keyed by the requested UUID;
the UUID starts with the pinned shard's tree ID and ends with the leaf hash
of the returned body; the body is a hashedrekord v0.0.1 whose publisher key
signed its SHA-256; the log ID is the trusted key's; the signed entry
timestamp verifies; the global index is the claimed one; the inclusion proof
reaches its root at the shard-local index; the checkpoint for that root is
signed by the trusted key for the pinned shard. Across entries: one index
offset, one publisher key, distinct hashes, integration on the claimed day in
log order, and the claimed integrated times where given. Against today's log: the shard's signed tree head, and a
consistency proof from each entry checkpoint to it.

**PROPOSED**: a live run against rekor.sigstore.dev. The UUIDs, global
indexes and integrated times in `run4-claims.json` match the job log of run
47647288080 (job 146075028340), read through the GitHub API on December 25,
2026. GitHub keeps that run's logs and artifact until about March 6, 2027.

It cannot establish what each SHA-256 commits to: the preimages of run
47647288080 were never saved (see `evidence/README.md` in PR #4).
