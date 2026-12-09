#!/usr/bin/env node
/**
 * Zero-dependency Node.js (>= 18) Tier A `newhpw://crypt1/` encoder matching
 * `src/protocol/partner/tier_a.rs` byte-for-byte:
 * X25519 + FIPS-202 SHA3-512 KDF + RFC 8439 ChaCha20-Poly1305 + RFC 8032 Ed25519.
 */

import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const CRYPT1_PREFIX = "newhpw://crypt1/";
export const CLIENT_LINK_EPOCH = 1;
const VER_1 = 0x01;
const FLAG_INLINE_PK = 0x10;
const MAX_PLAIN = 16 * 1024;
const KDF_DOM = Buffer.from("HPW-CRYPT1-KDF-V1", "ascii");
const SIG_DOM = Buffer.from("HPW-CRYPT1-V1", "ascii");

// Client Tier A Epoch-1 X25519 public key (derived from `src/protocol/partner/client_keys.rs`).
export const EPOCH_1_CLIENT_X25519_PK = Buffer.from(
  "80298a33de01edee3263e4679d33e19f84e833222a16ecfb756c5dc3511ebe79",
  "hex"
);

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function pushStr(parts, s) {
  const raw = Buffer.from(s, "utf8");
  if (raw.length > 0xffff) throw new Error("field exceeds u16 length");
  const len = Buffer.alloc(2);
  len.writeUInt16LE(raw.length, 0);
  parts.push(len, raw);
}

function encodePlain(opts) {
  const mirrors = opts.mirrors ?? [];
  if (mirrors.length > 255) throw new Error("too many mirrors (max 255)");
  const parts = [];
  pushStr(parts, opts.primaryUrl);
  parts.push(Buffer.from([mirrors.length]));
  for (const m of mirrors) pushStr(parts, m);

  const mask =
    (opts.inviteToken != null ? 1 : 0) |
    ((opts.providerId != null ? 1 : 0) << 1) |
    ((opts.profileTitle != null ? 1 : 0) << 2) |
    ((opts.themeBlake3 != null ? 1 : 0) << 3) |
    ((opts.routingBlake3 != null ? 1 : 0) << 4) |
    ((opts.manifestUrl != null ? 1 : 0) << 5) |
    ((opts.hwidSalt != null ? 1 : 0) << 6);
  parts.push(Buffer.from([mask]));

  if (opts.inviteToken != null) pushStr(parts, opts.inviteToken);
  if (opts.providerId != null) pushStr(parts, opts.providerId);
  if (opts.profileTitle != null) pushStr(parts, opts.profileTitle);
  for (const h of [opts.themeBlake3, opts.routingBlake3]) {
    if (h != null) {
      let b;
      if (Buffer.isBuffer(h)) {
        b = h;
      } else if (typeof h === "string" && /^[0-9a-fA-F]{64}$/.test(h.trim())) {
        b = Buffer.from(h.trim(), "hex");
      } else {
        throw new Error("BLAKE3 hash must be 32 bytes (64 hex chars)");
      }
      if (b.length !== 32) throw new Error("BLAKE3 hash must be 32 bytes");
      parts.push(b);
    }
  }
  if (opts.manifestUrl != null) pushStr(parts, opts.manifestUrl);
  if (opts.hwidSalt != null) {
    let b;
    if (Buffer.isBuffer(opts.hwidSalt)) {
      b = opts.hwidSalt;
    } else if (typeof opts.hwidSalt === "string" && /^[0-9a-fA-F]{32}$/.test(opts.hwidSalt.trim())) {
      b = Buffer.from(opts.hwidSalt.trim(), "hex");
    } else {
      throw new Error("hwidSalt must be 16 bytes (32 hex chars)");
    }
    if (b.length !== 16) throw new Error("hwidSalt must be 16 bytes");
    parts.push(b);
  }
  const plain = Buffer.concat(parts);
  if (plain.length > MAX_PLAIN) throw new Error("crypt1 plaintext exceeds 16 KiB");
  return plain;
}

/**
 * Encrypts and signs a Tier A `newhpw://crypt1/<b64url>` onboarding URI.
 */
export function sealCrypt1({
  providerSeedHex,
  primaryUrl,
  mirrors = [],
  policyMask = 0,
  expiresAt = 0,
  inviteToken = null,
  providerId = null,
  profileTitle = null,
  themeBlake3 = null,
  routingBlake3 = null,
  manifestUrl = null,
  hwidSalt = null,
  inlinePk = true,
  epoch = CLIENT_LINK_EPOCH,
  recipientX25519Pk = EPOCH_1_CLIENT_X25519_PK,
}) {
  if (typeof providerSeedHex !== "string") {
    throw new Error("providerSeedHex must be a 64-char hex string");
  }
  const cleanHex = providerSeedHex.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
    throw new Error("providerSeedHex must be exactly 64 hex chars (32 bytes)");
  }
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffff) {
    throw new Error("epoch must be an integer in 0..=65535");
  }
  const expBig = BigInt(expiresAt);
  if (expBig < 0n || expBig > 0xffff_ffff_ffff_ffffn) {
    throw new Error("expiresAt must fit in uint64");
  }
  const policyMask32 = Number(BigInt(policyMask) & 0xffff_ffffn);

  const seed = Buffer.from(cleanHex, "hex");
  let pkcs8Buf = null;
  let plain = null;
  let ss = null;
  let kdf = null;
  try {
    pkcs8Buf = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
    const edSk = crypto.createPrivateKey({
      key: pkcs8Buf,
      format: "der",
      type: "pkcs8",
    });
    const edPk = crypto.createPublicKey(edSk).export({ format: "der", type: "spki" }).subarray(12);

    plain = encodePlain({
      primaryUrl, mirrors, inviteToken, providerId, profileTitle,
      themeBlake3, routingBlake3, manifestUrl, hwidSalt,
    });

    const { privateKey: ephSk, publicKey: ephPubObj } = crypto.generateKeyPairSync("x25519");
    const ephPk = ephPubObj.export({ format: "der", type: "spki" }).subarray(12);
    const rcptPubObj = crypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, recipientX25519Pk]),
      format: "der",
      type: "spki",
    });
    ss = crypto.diffieHellman({ privateKey: ephSk, publicKey: rcptPubObj });
    if (ss.every((b) => b === 0)) throw new Error("low-order X25519 shared secret rejected");

    const vf = VER_1 | (inlinePk ? FLAG_INLINE_PK : 0);
    const fixedHdr = Buffer.alloc(15);
    fixedHdr.writeUInt8(vf, 0);
    fixedHdr.writeUInt16LE(epoch, 1);
    fixedHdr.writeBigUInt64LE(expBig, 3);
    fixedHdr.writeUInt32LE(policyMask32, 11);
    const hdr = inlinePk ? Buffer.concat([fixedHdr, ephPk, edPk]) : Buffer.concat([fixedHdr, ephPk]);

    kdf = crypto.createHash("sha3-512").update(KDF_DOM).update(ss).update(hdr).update(recipientX25519Pk).digest();
    const key = kdf.subarray(0, 32);
    const nonce = kdf.subarray(32, 44);

    const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    cipher.setAAD(hdr);
    const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();

    const body = Buffer.concat([hdr, ct, tag]);
    const sig = crypto.sign(null, Buffer.concat([SIG_DOM, body]), edSk);
    return CRYPT1_PREFIX + Buffer.concat([body, sig]).toString("base64url");
  } finally {
    seed.fill(0);
    if (pkcs8Buf) pkcs8Buf.fill(0);
    if (plain) plain.fill(0);
    if (ss) ss.fill(0);
    if (kdf) kdf.fill(0);
  }
}

// CLI entry point: node encode_crypt1.mjs <64_hex_seed> <https_sub_url> [title]
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const [seedHex, url, title] = process.argv.slice(2);
  if (!seedHex || !url) {
    console.error("Usage: node encode_crypt1.mjs <64_hex_seed> <https_sub_url> [title]");
    process.exit(2);
  }
  const uri = sealCrypt1({
    providerSeedHex: seedHex,
    primaryUrl: url,
    profileTitle: title ?? null,
    expiresAt: Math.floor(Date.now() / 1000) + 86400,
  });
  console.log(uri);
}
