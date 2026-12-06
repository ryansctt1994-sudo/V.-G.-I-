"""Stamp one SHA-256 digest with OpenTimestamps, without the file it came from.

usage: python ots_stamp_hash.py HEX_DIGEST OUT.ots

Builds the same proof that `ots stamp FILE` (opentimestamps-client 0.7.2)
writes for a file whose SHA-256 is HEX_DIGEST:

    file digest -> append 16 random bytes -> SHA-256 -> calendars

so the calendars receive only the nonce-blinded 32-byte hash, never the
digest itself. The proof needs replies from at least 2 of the 4 default
calendars, as the client does. The written .ots file holds the digest and
the nonce, so anyone who can read it can see the digest.

`ots verify -d HEX_DIGEST OUT.ots` (or `ots verify OUT.ots` beside the
original file) checks it once a Bitcoin block has confirmed it; until then
`ots upgrade` reports it as pending.
"""
import os, re, sys, types
from pathlib import Path

from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import StreamDeserializationContext, StreamSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
from otsclient.cmds import create_timestamp

CALENDARS = [
    'https://a.pool.opentimestamps.org',
    'https://b.pool.opentimestamps.org',
    'https://a.pool.eternitywall.com',
    'https://ots.btc.catallaxy.com',
]
MIN_REPLIES = 2
TIMEOUT = 15


def build(digest: bytes, nonce: bytes):
    """Return (detached file, tip timestamp) exactly as `ots stamp` lays them out."""
    if len(digest) != 32 or len(nonce) != 16:
        raise ValueError('need a 32-byte digest and a 16-byte nonce')
    detached = DetachedTimestampFile(OpSHA256(), Timestamp(digest))
    tip = detached.timestamp.ops.add(OpAppend(nonce)).ops.add(OpSHA256())
    return detached, tip


def pending_calendars(detached) -> list[str]:
    return sorted({a.uri for _, a in detached.timestamp.all_attestations()
                   if isinstance(a, PendingAttestation)})


def main(argv) -> int:
    if len(argv) != 3 or not re.fullmatch(r'[0-9a-f]{64}', argv[1]):
        print('usage: ots_stamp_hash.py HEX_DIGEST(64 lowercase hex) OUT.ots', file=sys.stderr)
        return 2
    digest, out = bytes.fromhex(argv[1]), Path(argv[2])
    if out.exists():
        print(f'refusing to overwrite {out}', file=sys.stderr)
        return 2

    detached, tip = build(digest, os.urandom(16))
    print('blinded hash sent to the calendars:', tip.msg.hex())
    # Same 2-of-4 submission the client's `ots stamp` uses; exits non-zero
    # if fewer than MIN_REPLIES calendars answer.
    create_timestamp(tip, CALENDARS, types.SimpleNamespace(
        use_btc_wallet=False, m=MIN_REPLIES, timeout=TIMEOUT))

    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, 'xb') as fd:
        detached.serialize(StreamSerializationContext(fd))

    # Read the proof back and check it commits to the digest we were given.
    with open(out, 'rb') as fd:
        back = DetachedTimestampFile.deserialize(StreamDeserializationContext(fd))
    if back.file_digest != digest or not isinstance(back.file_hash_op, OpSHA256):
        print('written proof does not commit to the given digest', file=sys.stderr)
        return 1
    calendars = pending_calendars(back)
    if len(calendars) < MIN_REPLIES:
        print(f'only {len(calendars)} calendar(s) in the proof', file=sys.stderr)
        return 1
    print('file digest in proof:', back.file_digest.hex())
    print('calendars that accepted it:', ', '.join(calendars))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
