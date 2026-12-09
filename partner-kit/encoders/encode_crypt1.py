#!/usr/bin/env python3
"""
Byte-for-byte compatible Tier A `newhpw://crypt1/` encoder matching
`src/protocol/partner/tier_a.rs` (X25519 + FIPS-202 SHA3-512 KDF +
RFC 8439 ChaCha20-Poly1305 + RFC 8032 Ed25519 Encrypt-then-Sign).

Dependency: `pip install cryptography` (Python 3.9+).
"""

from __future__ import annotations

import base64
import hashlib
import struct
import time
from typing import Optional, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CRYPT1_PREFIX = "newhpw://crypt1/"
VER_1 = 0x01
FLAG_INLINE_PK = 0x10
CLIENT_LINK_EPOCH = 1
SIG_DOM = b"HPW-CRYPT1-V1"
KDF_DOM = b"HPW-CRYPT1-KDF-V1"
PROVIDER_WRITABLE_MASK = 0xFFFF_FFFF
MAX_PLAIN = 16 * 1024

# Client Tier A Epoch-1 X25519 public key (derived from `src/protocol/partner/client_keys.rs`).
EPOCH_1_CLIENT_X25519_PK = bytes.fromhex(
    "80298a33de01edee3263e4679d33e19f84e833222a16ecfb756c5dc3511ebe79"
)


def _put_str(buf: bytearray, s: str) -> None:
    raw = s.encode("utf-8")
    if len(raw) > 0xFFFF:
        raise ValueError("field exceeds u16 length")
    buf += struct.pack("<H", len(raw))
    buf += raw


def _encode_plain(
    primary_url: str,
    mirrors: Sequence[str] = (),
    invite_token: Optional[str] = None,
    provider_id: Optional[str] = None,
    profile_title: Optional[str] = None,
    theme_blake3: Optional[bytes] = None,
    routing_blake3: Optional[bytes] = None,
    manifest_url: Optional[str] = None,
    hwid_salt: Optional[bytes] = None,
) -> bytes:
    if len(mirrors) > 255:
        raise ValueError("too many mirrors (max 255)")
    buf = bytearray()
    _put_str(buf, primary_url)
    buf.append(len(mirrors))
    for m in mirrors:
        _put_str(buf, m)

    mask = (
        (1 if invite_token is not None else 0)
        | ((1 if provider_id is not None else 0) << 1)
        | ((1 if profile_title is not None else 0) << 2)
        | ((1 if theme_blake3 is not None else 0) << 3)
        | ((1 if routing_blake3 is not None else 0) << 4)
        | ((1 if manifest_url is not None else 0) << 5)
        | ((1 if hwid_salt is not None else 0) << 6)
    )
    buf.append(mask)
    for opt_s in (invite_token, provider_id, profile_title):
        if opt_s is not None:
            _put_str(buf, opt_s)
    for opt_32 in (theme_blake3, routing_blake3):
        if opt_32 is not None:
            if len(opt_32) != 32:
                raise ValueError("BLAKE3 hash must be exactly 32 bytes")
            buf += opt_32
    if manifest_url is not None:
        _put_str(buf, manifest_url)
    if hwid_salt is not None:
        if len(hwid_salt) != 16:
            raise ValueError("hwid_salt must be exactly 16 bytes")
        buf += hwid_salt
    if len(buf) > MAX_PLAIN:
        raise ValueError("crypt1 plaintext exceeds 16 KiB")
    return bytes(buf)


def seal_crypt1(
    provider_seed_hex: str,
    primary_url: str,
    *,
    mirrors: Sequence[str] = (),
    policy_mask: int = 0,
    expires_at: int = 0,
    invite_token: Optional[str] = None,
    provider_id: Optional[str] = None,
    profile_title: Optional[str] = None,
    theme_blake3: Optional[bytes] = None,
    routing_blake3: Optional[bytes] = None,
    manifest_url: Optional[str] = None,
    hwid_salt: Optional[bytes] = None,
    inline_pk: bool = True,
    epoch: int = CLIENT_LINK_EPOCH,
    recipient_x25519_pk: bytes = EPOCH_1_CLIENT_X25519_PK,
) -> str:
    """Encrypts and signs a Tier A `newhpw://crypt1/<b64url>` onboarding URI."""
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not (0 <= epoch <= 0xFFFF):
        raise ValueError("epoch must be an integer in 0..=65535")
    if isinstance(expires_at, bool) or not isinstance(expires_at, int) or not (0 <= expires_at <= 0xFFFF_FFFF_FFFF_FFFF):
        raise ValueError("expires_at must be an integer in 0..=2^64-1")
    clean_hex = provider_seed_hex.strip().removeprefix("0x").removeprefix("0X")
    if len(clean_hex) != 64:
        raise ValueError("provider_seed_hex must be exactly 64 hex chars (32 bytes)")
    seed = bytes.fromhex(clean_hex)
    if len(seed) != 32:
        raise ValueError("provider_seed_hex must decode to 32 bytes")
    ed_sk = Ed25519PrivateKey.from_private_bytes(seed)
    ed_pk = ed_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    plain = _encode_plain(
        primary_url, mirrors, invite_token, provider_id, profile_title,
        theme_blake3, routing_blake3, manifest_url, hwid_salt,
    )
    eph_sk = X25519PrivateKey.generate()
    eph_pk = eph_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss = eph_sk.exchange(X25519PublicKey.from_public_bytes(recipient_x25519_pk))
    if ss == b"\x00" * 32:
        raise ValueError("low-order X25519 shared secret rejected")

    vf = VER_1 | (FLAG_INLINE_PK if inline_pk else 0)
    hdr = bytearray()
    hdr.append(vf)
    hdr += struct.pack("<HQI", epoch, expires_at, policy_mask & PROVIDER_WRITABLE_MASK)
    hdr += eph_pk
    if inline_pk:
        hdr += ed_pk
    hdr_bytes = bytes(hdr)

    kdf = hashlib.sha3_512(KDF_DOM + ss + hdr_bytes + recipient_x25519_pk).digest()
    key, nonce = kdf[:32], kdf[32:44]
    ct_and_tag = ChaCha20Poly1305(key).encrypt(nonce, plain, hdr_bytes)

    body = hdr_bytes + ct_and_tag
    sig = ed_sk.sign(SIG_DOM + body)
    token = base64.urlsafe_b64encode(body + sig).rstrip(b"=").decode("ascii")
    return f"{CRYPT1_PREFIX}{token}"


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Mint a newhpw://crypt1/ URI")
    ap.add_argument("--key-hex", required=True, help="64-char Ed25519 seed hex")
    ap.add_argument("--url", required=True, help="Primary HTTPS subscription URL")
    ap.add_argument("--mirror", action="append", default=[], help="Failover mirror URL")
    ap.add_argument("--policy", default="0", help="Policy bitmask (dec or 0x hex)")
    ap.add_argument("--expire-secs", type=int, default=86400, help="TTL seconds (0=never)")
    ap.add_argument("--title", default=None)
    ap.add_argument("--provider-id", default=None)
    ap.add_argument("--invite", default=None)
    ap.add_argument("--no-inline-pk", action="store_true")
    ns = ap.parse_args()

    if ns.expire_secs < 0:
        ap.error("--expire-secs must be >= 0")
    exp = 0 if ns.expire_secs == 0 else int(time.time()) + ns.expire_secs
    uri = seal_crypt1(
        ns.key_hex,
        ns.url,
        mirrors=ns.mirror,
        policy_mask=int(ns.policy, 0),
        expires_at=exp,
        profile_title=ns.title,
        provider_id=ns.provider_id,
        invite_token=ns.invite,
        inline_pk=not ns.no_inline_pk,
    )
    print(uri)
