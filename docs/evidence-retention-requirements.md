# GIE Evidence Retention Requirements, ER-001 to ER-006

> **Status: PROPOSED. Not ratified.**
> Parent provision: GIE-012, Evidence Durability (itself still proposed).
> Applicability: PR #4 and later evidence-retention qualification.
>
> This is a proposed specification revision, recorded in the repository on
> 2026-12-06 to close a traceability gap. The text below was consolidated by
> ChatGPT on 2026-12-06 from the original six requirements, which came out of
> the analysis of the evidence-retention gaps after the first successful
> Rekor publication, together with review findings F01 to F05 on PR #4. It is
> not previously ratified verbatim text, and recording it here ratifies
> nothing.
>
> These requirements do not authorize publication, repository permission
> changes, constitutional amendments or production deployment.
>
> How the code at each revision meets each clause is assessed separately, in
> [evidence-retention-compliance.md](evidence-retention-compliance.md).

## ER-001: Canonical preimage retention

The exact canonical preimages required to reconstruct and verify published
cryptographic commitments must be retained before external publication.

Requirements:

- Preserve canonical checkpoint and batch preimages.
- Preserve exact serialized bytes and applicable schema versions.
- Bind retained preimages to their corresponding published commitments.
- Complete required durable writes before initiating publication.
- Fail closed if mandatory preimage persistence fails.
- Retain partial-publication records when an external commitment succeeds
  but subsequent local processing fails.

A published digest without its required preimage is insufficient for
independent semantic reconstruction.

## ER-002: Public verification material

The evidence package must retain the public cryptographic material necessary
for independent verification.

Requirements:

- Retain applicable publisher, kernel and governance public keys.
- Retain signed trust configuration and key identifiers.
- Preserve signatures and their associated canonical messages.
- Document algorithms and serialization conventions.
- Exclude private keys, credentials, access tokens and other secret material.

The verifier must not require access to the original private signing keys or
privileged execution environment.

## ER-003: Independent transparency trust anchor

External transparency verification must depend on an independently
established trust anchor, rather than accepting a public key solely because
it appears inside the evidence archive.

Requirements:

- Identify the expected transparency log and shard.
- Retain the pinned public verification key and its provenance.
- Verify signed checkpoints, inclusion proofs and required consistency proofs.
- Reject unauthorized key substitution.
- Distinguish externally trusted log identity from archive-local
  organizational trust configuration.

An archive must not be capable of manufacturing its own external trust
authority.

## ER-004: Falsifiable offline verification

The retained evidence must support offline verification that demonstrably
rejects invalid or incomplete evidence.

Required negative controls include:

- Missing canonical preimage.
- Altered canonical preimage.
- Substituted verification key.
- Invalid signature.
- Corrupted inclusion proof.
- Corrupted consistency proof.
- Missing mandatory authenticated checkpoint.
- Incomplete or refused evidence seal.

Mandatory verification must remain effective under both normal Python
execution and Python optimization mode (`-O`).

Supplementary material that cannot be authenticated must be explicitly
identified as unverified and must not contribute to successful qualification.

## ER-005: Transparency coordinate integrity

The evidence package must preserve and distinguish the identifiers and
coordinate systems used by the transparency service.

Requirements:

- Retain entry UUIDs.
- Retain global log indexes.
- Retain shard or tree identity.
- Retain shard-local Merkle leaf positions where required.
- Retain signed tree sizes, roots and applicable proof boundaries.
- Validate the relationship between these fields during verification.

Global log indexes must not be silently substituted for shard-local Merkle
coordinates.

## ER-006: Durable evidence custody

Successful artifact generation or temporary artifact upload does not
establish durable evidence preservation.

Requirements:

- Declare the intended audit lifetime.
- Preserve the exact sealed evidence archive and its cryptographic digest.
- Verify archive integrity after retrieval.
- Retain source revision, execution identity and preservation provenance.
- Make preservation failure explicit.
- Distinguish repository storage from independently administered custody.
- Demonstrate retrieval and verification throughout the claimed retention
  scope.

Temporary CI artifact retention is not permanent preservation. Repository
preservation alone does not establish independent witness qualification.

## Qualification rule

Each requirement must receive a separate implementation and evidence
disposition:

- IMPLEMENTED AND TESTED
- IMPLEMENTED — QUALIFICATION PENDING
- PARTIALLY IMPLEMENTED
- NOT IMPLEMENTED
- NOT APPLICABLE — JUSTIFICATION REQUIRED

No requirement may be closed solely through narrative assertion.
