#!/usr/bin/env node
/**
 * Zero-dependency Node.js (>= 18) Tier A `newhpw://crypt1/` encoder matching
 * `src/protocol/partner/tier_a.rs` byte-for-byte:
 * X25519 + FIPS-202 SHA3-512 KDF + RFC 8439 ChaCha20-Poly1305 + RFC 8032 Ed25519.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const CRYPT1_PREFIX = "newhpw://crypt1/";
export const CLIENT_LINK_EPOCH = 1;
const VER_1 = 0x01;
const FLAG_INLINE_PK = 0x10;
const MAX_PLAIN = 16 * 1024;
const MAX_URI_LEN = 24 * 1024;
const MAX_MIRRORS = 4;
const KDF_DOM = Buffer.from("HPW-CRYPT1-KDF-V1", "ascii");
const SIG_DOM = Buffer.from("HPW-CRYPT1-V1", "ascii");

// Client Tier A Epoch-1 X25519 public key (derived from `src/protocol/partner/client_keys.rs`).
export const EPOCH_1_CLIENT_X25519_PK = Buffer.from(
  "80298a33de01edee3263e4679d33e19f84e833222a16ecfb756c5dc3511ebe79",
  "hex"
);

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");

function isNonPublicIpv4(ip) {
  const parts = ip.split(".").map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // RFC 6598 CGNAT
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function expandIpv6(ip) {
  let clean = ip.toLowerCase();
  const zoneIdx = clean.indexOf("%");
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);
  // Handle IPv4-mapped trailing dotted quad (e.g. ::ffff:127.0.0.1)
  if (clean.includes(".")) {
    const lastColon = clean.lastIndexOf(":");
    const v4 = clean.slice(lastColon + 1).split(".").map(Number);
    if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    clean = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - left.length - right.length : 0;
  if (fill < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const groups = [...left, ...Array(fill).fill("0"), ...right].map((g) => parseInt(g, 16));
  if (groups.length !== 8 || groups.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

function isNonPublicIpv6(ip) {
  const g = expandIpv6(ip);
  if (!g) return true;
  // :: (unspecified) and ::1 (loopback)
  if (g.slice(0, 7).every((x) => x === 0) && (g[7] === 0 || g[7] === 1)) return true;
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
    return isNonPublicIpv4(v4);
  }
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  return false;
}

function validatePublicHttpsUrl(value, label) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${label} must be a non-empty https:// URL`);
  }
  if (/[\x00-\x1f\x7f\s]/.test(value)) {
    throw new Error(`${label} must not contain control characters or whitespace`);
  }
  if (!/^https:\/\//i.test(value)) {
    throw new Error(`${label} must use https:// scheme`);
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${label} is not a valid URL`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`${label} must use https:// scheme`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not embed URL credentials`);
  }
  const rawHost = parsed.hostname.toLowerCase();
  if (!rawHost) {
    throw new Error(`${label} must include a hostname`);
  }
  const host = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    if (isNonPublicIpv4(host)) throw new Error(`${label} must not target a private/local IPv4 address`);
  } else if (ipVer === 6) {
    if (isNonPublicIpv6(host)) throw new Error(`${label} must not target a private/local IPv6 address`);
  } else {
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      !host.includes(".")
    ) {
      throw new Error(`${label} must use a public hostname`);
    }
  }
}

function toFixedBytes(value, expectedLen, label) {
  let b;
  if (value instanceof Uint8Array) {
    b = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  } else if (typeof value === "string") {
    const clean = value.trim().replace(/^0x/i, "");
    const re = new RegExp(`^[0-9a-fA-F]{${expectedLen * 2}}$`);
    if (!re.test(clean)) {
      throw new Error(`${label} must be ${expectedLen} bytes (${expectedLen * 2} hex chars)`);
    }
    b = Buffer.from(clean, "hex");
  } else {
    throw new Error(`${label} must be ${expectedLen} bytes (Uint8Array/Buffer or hex string)`);
  }
  if (b.length !== expectedLen) {
    throw new Error(`${label} must be exactly ${expectedLen} bytes`);
  }
  return b;
}

function pushStr(parts, s) {
  const raw = Buffer.from(s, "utf8");
  if (raw.length > 0xffff) throw new Error("field exceeds u16 length");
  const len = Buffer.alloc(2);
  len.writeUInt16LE(raw.length, 0);
  parts.push(len, raw);
}

function encodePlain(opts) {
  validatePublicHttpsUrl(opts.primaryUrl, "primaryUrl");
  const mirrors = opts.mirrors ?? [];
  if (!Array.isArray(mirrors)) throw new Error("mirrors must be an array");
  if (mirrors.length > MAX_MIRRORS) throw new Error(`too many mirrors (max ${MAX_MIRRORS})`);
  for (let i = 0; i < mirrors.length; i += 1) {
    validatePublicHttpsUrl(mirrors[i], `mirrors[${i}]`);
  }
  if (opts.manifestUrl != null) {
    validatePublicHttpsUrl(opts.manifestUrl, "manifestUrl");
  }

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
    if (h != null) parts.push(toFixedBytes(h, 32, "BLAKE3 hash"));
  }
  if (opts.manifestUrl != null) pushStr(parts, opts.manifestUrl);
  if (opts.hwidSalt != null) parts.push(toFixedBytes(opts.hwidSalt, 16, "hwidSalt"));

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
  if (typeof expiresAt === "boolean") {
    throw new Error("expiresAt must fit in uint64");
  }
  const expBig = BigInt(expiresAt);
  if (expBig < 0n || expBig > 0xffff_ffff_ffff_ffffn) {
    throw new Error("expiresAt must fit in uint64");
  }
  if (typeof policyMask === "boolean") {
    throw new Error("policyMask must fit in uint32 (0..=0xffffffff)");
  }
  const polBig = BigInt(policyMask);
  if (polBig < 0n || polBig > 0xffff_ffffn) {
    throw new Error("policyMask must fit in uint32 (bits >= 2^32 are reserved for client provenance)");
  }
  const policyMask32 = Number(polBig);

  if (!(recipientX25519Pk instanceof Uint8Array)) {
    throw new Error("recipientX25519Pk must be a 32-byte Uint8Array or Buffer");
  }
  const rcptPk = Buffer.from(
    recipientX25519Pk.buffer,
    recipientX25519Pk.byteOffset,
    recipientX25519Pk.byteLength
  );
  if (rcptPk.length !== 32) {
    throw new Error("recipientX25519Pk must be exactly 32 bytes");
  }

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
      key: Buffer.concat([X25519_SPKI_PREFIX, rcptPk]),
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

    kdf = crypto.createHash("sha3-512").update(KDF_DOM).update(ss).update(hdr).update(rcptPk).digest();
    const key = kdf.subarray(0, 32);
    const nonce = kdf.subarray(32, 44);

    const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    cipher.setAAD(hdr);
    const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();

    const body = Buffer.concat([hdr, ct, tag]);
    const sig = crypto.sign(null, Buffer.concat([SIG_DOM, body]), edSk);
    const uri = CRYPT1_PREFIX + Buffer.concat([body, sig]).toString("base64url");
    if (uri.length > MAX_URI_LEN) {
      throw new Error("crypt1 URI exceeds 24 KiB");
    }
    return uri;
  } finally {
    seed.fill(0);
    if (pkcs8Buf) pkcs8Buf.fill(0);
    if (plain) plain.fill(0);
    if (ss) ss.fill(0);
    if (kdf) kdf.fill(0);
  }
}

function parseCliArgs(argv) {
  const opts = {
    keyFile: null,
    url: null,
    mirrors: [],
    policyMask: 0n,
    expireSecs: 86400,
    title: null,
    providerId: null,
    invite: null,
    manifestUrl: null,
    inlinePk: true,
    positional: [],
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--no-inline-pk") {
      opts.inlinePk = false;
    } else if (arg === "--key-file" || arg === "--url" || arg === "--mirror" || arg === "--policy" ||
               arg === "--expire-secs" || arg === "--title" || arg === "--provider-id" || arg === "--invite" ||
               arg === "--manifest-url") {
      const val = argv[i + 1];
      if (val === undefined) throw new Error(`Option ${arg} requires a value`);
      i += 1;
      if (arg === "--key-file") opts.keyFile = val;
      else if (arg === "--url") opts.url = val;
      else if (arg === "--mirror") opts.mirrors.push(val);
      else if (arg === "--policy") opts.policyMask = BigInt(val);
      else if (arg === "--expire-secs") opts.expireSecs = Number(val);
      else if (arg === "--title") opts.title = val;
      else if (arg === "--provider-id") opts.providerId = val;
      else if (arg === "--invite") opts.invite = val;
      else if (arg === "--manifest-url") opts.manifestUrl = val;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      opts.positional.push(arg);
    }
  }
  return opts;
}

// CLI entry point (prefer --key-file or HPW_PARTNER_KEY_HEX over positional argv key)
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    let seedHex = null;
    if (opts.keyFile) {
      seedHex = fs.readFileSync(opts.keyFile, "utf8").trim();
    } else if (process.env.HPW_PARTNER_KEY_HEX) {
      seedHex = process.env.HPW_PARTNER_KEY_HEX.trim();
    } else if (opts.positional.length >= 2) {
      console.error(
        "WARNING: Passing the Ed25519 seed via CLI argv exposes it to process listings and shell history; use --key-file <path> or HPW_PARTNER_KEY_HEX instead."
      );
      seedHex = opts.positional[0];
      opts.url = opts.url ?? opts.positional[1];
      opts.title = opts.title ?? opts.positional[2] ?? null;
    }
    if (!opts.url && opts.positional.length === 1 && (opts.keyFile || process.env.HPW_PARTNER_KEY_HEX)) {
      opts.url = opts.positional[0];
    }
    if (!seedHex || !opts.url) {
      console.error(
        "Usage: node encode_crypt1.mjs --key-file <path> --url <https_sub_url> [--mirror <url>]... [--policy <dec|0xhex>] [--expire-secs <n>] [--title <str>] [--provider-id <id>] [--invite <tok>] [--manifest-url <url>] [--no-inline-pk]\n" +
        "   or: HPW_PARTNER_KEY_HEX=<64_hex_seed> node encode_crypt1.mjs --url <https_sub_url> ..."
      );
      process.exit(2);
    }
    if (!Number.isInteger(opts.expireSecs) || opts.expireSecs < 0) {
      throw new Error("--expire-secs must be a non-negative integer");
    }
    const exp = opts.expireSecs === 0 ? 0 : Math.floor(Date.now() / 1000) + opts.expireSecs;
    const uri = sealCrypt1({
      providerSeedHex: seedHex,
      primaryUrl: opts.url,
      mirrors: opts.mirrors,
      policyMask: opts.policyMask,
      expiresAt: exp,
      profileTitle: opts.title,
      providerId: opts.providerId,
      inviteToken: opts.invite,
      manifestUrl: opts.manifestUrl,
      inlinePk: opts.inlinePk,
    });
    console.log(uri);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}
