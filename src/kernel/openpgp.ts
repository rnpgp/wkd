import { sha1, toHex } from "./sha1";
import { sha256 } from "./sha256";
import { asciiLower } from "./wkd";
import { algorithmName, algorithmPublicKeyMaterialLength } from "./algorithms";

export const MAX_KEY_BYTES = 1024 * 1024;
export const MAX_UIDS = 20;
export const MAX_UID_BYTES = 1024;
const MAX_PACKETS = 10_000;
const MAX_PARTIAL_CHUNKS = 4096;

export type OpenPgpErrorCode =
  | "INVALID_ARMOR"
  | "INVALID_BASE64"
  | "CRC_MISMATCH"
  | "TOO_LARGE"
  | "SECRET_KEY"
  | "MALFORMED_PACKET"
  | "INVALID_UID"
  | "NO_PUBLIC_KEY"
  | "UNSUPPORTED_KEY_VERSION"
  | "MULTIPLE_PUBLIC_KEYS"
  | "INVALID_UTF8";

export class OpenPgpError extends Error {
  readonly code: OpenPgpErrorCode;

  constructor(code: OpenPgpErrorCode, message: string) {
    super(message);
    this.name = "OpenPgpError";
    this.code = code;
  }
}

export interface OpenPgpSubkey {
  fingerprint: string;
  key_id: string;
  version: number;
  algorithm: number;
  creation_time: number;
}

export interface ParsedPublicKey {
  binary: Uint8Array;
  fingerprint: string;
  key_id: string;
  version: number;
  algorithm: number;
  creation_time: number;
  uids: string[];
  emails: string[];
  subkeys: OpenPgpSubkey[];
  size: number;
}

/** OpenPGP ASCII armor CRC-24. */
export function crc24(data: Uint8Array): number {
  let crc = 0xb704ce;
  for (const byte of data) {
    crc ^= byte << 16;
    for (let i = 0; i < 8; i += 1) {
      crc <<= 1;
      if ((crc & 0x1000000) !== 0) crc ^= 0x1864cfb;
    }
  }
  return crc & 0xffffff;
}

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < BASE64_ALPHABET.length; i += 1) {
    table[BASE64_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

function base64Value(code: number): number {
  if (code < 0 || code >= 128) return -1;
  return BASE64_LOOKUP[code]!;
}

export function decodeBase64(input: string): Uint8Array {
  const cleaned = input.replace(/[ \t\r\n]/g, "");
  if (cleaned.length === 0) return new Uint8Array(0);
  if (cleaned.length % 4 !== 0) {
    throw new OpenPgpError("INVALID_BASE64", "Invalid base64 length.");
  }

  let padding = 0;
  if (cleaned.endsWith("==")) padding = 2;
  else if (cleaned.endsWith("=")) padding = 1;

  const output = new Uint8Array((cleaned.length / 4) * 3 - padding);
  let outPos = 0;

  for (let i = 0; i < cleaned.length; i += 4) {
    const c0 = cleaned.charCodeAt(i);
    const c1 = cleaned.charCodeAt(i + 1);
    const c2 = cleaned.charCodeAt(i + 2);
    const c3 = cleaned.charCodeAt(i + 3);
    const isLast = i + 4 === cleaned.length;

    const v0 = base64Value(c0);
    const v1 = base64Value(c1);
    if (v0 < 0 || v1 < 0) {
      throw new OpenPgpError("INVALID_BASE64", "Invalid base64 character.");
    }

    if (c2 === 61) {
      if (!isLast || c3 !== 61 || padding !== 2) {
        throw new OpenPgpError("INVALID_BASE64", "Invalid base64 padding.");
      }
      if ((v1 & 0x0f) !== 0) {
        throw new OpenPgpError("INVALID_BASE64", "Non-zero base64 padding bits.");
      }
      output[outPos++] = (v0 << 2) | (v1 >> 4);
      continue;
    }
    const v2 = base64Value(c2);
    if (v2 < 0) {
      throw new OpenPgpError("INVALID_BASE64", "Invalid base64 character.");
    }
    if (c3 === 61) {
      if (!isLast || padding !== 1) {
        throw new OpenPgpError("INVALID_BASE64", "Invalid base64 padding.");
      }
      if ((v2 & 0x03) !== 0) {
        throw new OpenPgpError("INVALID_BASE64", "Non-zero base64 padding bits.");
      }
      output[outPos++] = (v0 << 2) | (v1 >> 4);
      output[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
      continue;
    }
    const v3 = base64Value(c3);
    if (v3 < 0) {
      throw new OpenPgpError("INVALID_BASE64", "Invalid base64 character.");
    }
    output[outPos++] = (v0 << 2) | (v1 >> 4);
    output[outPos++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    output[outPos++] = ((v2 & 0x03) << 6) | v3;
  }
  return output;
}

/**
 * Decode an ASCII-armored public key block. Secret-key armor types are
 * rejected explicitly. If a CRC-24 checksum line is present it is verified.
 */
export function decodeAsciiArmor(armored: string, maxBytes = MAX_KEY_BYTES): Uint8Array {
  if (typeof armored !== "string") {
    throw new OpenPgpError("INVALID_ARMOR", "Key must be an ASCII-armored string.");
  }
  if (armored.length > maxBytes * 2 + 8192) {
    throw new OpenPgpError("TOO_LARGE", "Key exceeds the maximum allowed size.");
  }

  const normalizedArmor = armored.startsWith("\ufeff") ? armored.slice(1) : armored;
  const lines = normalizedArmor.split(/\r\n|\n|\r/).map((line) => line.trim());
  let start = 0;
  while (start < lines.length && lines[start] === "") start += 1;
  if (start >= lines.length) {
    throw new OpenPgpError("INVALID_ARMOR", "Missing ASCII armor header.");
  }

  const beginMatch = /^-----BEGIN ([A-Z0-9 ]+)-----$/.exec(lines[start]!);
  if (!beginMatch) {
    throw new OpenPgpError("INVALID_ARMOR", "Missing ASCII armor header.");
  }
  const label = beginMatch[1]!;
  if (label.includes("PRIVATE KEY") || label.includes("SECRET KEY")) {
    throw new OpenPgpError("SECRET_KEY", "Secret key blocks are not accepted.");
  }
  if (label !== "PGP PUBLIC KEY BLOCK") {
    throw new OpenPgpError("INVALID_ARMOR", "Only PGP public key blocks are accepted.");
  }

  let end = lines.length - 1;
  while (end > start && lines[end] === "") end -= 1;
  if (lines[end] !== `-----END ${label}-----`) {
    throw new OpenPgpError("INVALID_ARMOR", "Missing ASCII armor footer or trailing data.");
  }

  const inner = lines.slice(start + 1, end);
  const blankIndex = inner.findIndex((line) => line === "");
  let headers: string[] = [];
  let bodyLines: string[];
  if (blankIndex === -1) {
    bodyLines = inner;
  } else {
    headers = inner.slice(0, blankIndex);
    bodyLines = inner.slice(blankIndex + 1);
  }
  for (const header of headers) {
    if (!/^[A-Za-z0-9-]+:.*$/.test(header) || /[\u0000-\u001f\u007f]/.test(header)) {
      throw new OpenPgpError("INVALID_ARMOR", "Malformed ASCII armor header.");
    }
  }

  const nonEmptyBody = bodyLines.filter((line) => line !== "");
  if (nonEmptyBody.length === 0) {
    throw new OpenPgpError("INVALID_ARMOR", "ASCII armor contains no key data.");
  }

  let checksumLine: string | null = null;
  const lastLine = nonEmptyBody[nonEmptyBody.length - 1]!;
  if (lastLine.startsWith("=")) {
    checksumLine = lastLine;
    nonEmptyBody.pop();
  }
  for (const line of nonEmptyBody) {
    if (line.startsWith("=")) {
      throw new OpenPgpError("INVALID_ARMOR", "Unexpected ASCII armor checksum line.");
    }
  }
  if (nonEmptyBody.length === 0) {
    throw new OpenPgpError("INVALID_ARMOR", "ASCII armor contains no key data.");
  }

  let binary: Uint8Array;
  try {
    binary = decodeBase64(nonEmptyBody.join(""));
  } catch (cause) {
    if (cause instanceof OpenPgpError) throw cause;
    throw new OpenPgpError("INVALID_BASE64", "Invalid base64 in ASCII armor.");
  }
  if (binary.length === 0) {
    throw new OpenPgpError("INVALID_ARMOR", "ASCII armor contains no key data.");
  }
  if (binary.length > maxBytes) {
    throw new OpenPgpError("TOO_LARGE", "Key exceeds the maximum allowed size.");
  }

  if (checksumLine !== null) {
    const match = /^=([A-Za-z0-9+/]{4})$/.exec(checksumLine);
    if (!match) {
      throw new OpenPgpError("INVALID_ARMOR", "Malformed ASCII armor checksum.");
    }
    const expectedBytes = decodeBase64(match[1]!);
    if (expectedBytes.length !== 3) {
      throw new OpenPgpError("INVALID_ARMOR", "Malformed ASCII armor checksum.");
    }
    const expected = (expectedBytes[0]! << 16) | (expectedBytes[1]! << 8) | expectedBytes[2]!;
    if (expected !== crc24(binary)) {
      throw new OpenPgpError("CRC_MISMATCH", "ASCII armor checksum mismatch.");
    }
  }
  return binary;
}

interface RawPacket {
  tag: number;
  body: Uint8Array;
}

function scanPackets(binary: Uint8Array): RawPacket[] {
  const packets: RawPacket[] = [];
  let pos = 0;
  const totalLength = binary.length;

  const fail = (message: string): never => {
    throw new OpenPgpError("MALFORMED_PACKET", message);
  };

  if (totalLength === 0) fail("Key data is empty.");

  while (pos < totalLength) {
    if (packets.length >= MAX_PACKETS) {
      fail("Packet stream contains too many packets.");
    }
    const first = binary[pos++]!;
    if ((first & 0x80) === 0) {
      fail("Invalid OpenPGP packet header.");
    }

    let tag: number;
    let body: Uint8Array;

    if ((first & 0x40) !== 0) {
      tag = first & 0x3f;
      if (tag === 0) fail("Invalid OpenPGP packet tag.");

      const chunks: Uint8Array[] = [];
      let chunkTotal = 0;
      let lengthByte = 0;
      for (;;) {
        if (pos >= totalLength) fail("Truncated OpenPGP packet length.");
        lengthByte = binary[pos++]!;
        if (lengthByte >= 224 && lengthByte <= 254) {
          if (chunks.length >= MAX_PARTIAL_CHUNKS) {
            fail("Partial packet contains too many chunks.");
          }
          const chunkLength = 2 ** (lengthByte & 0x1f);
          if (chunkLength > totalLength - pos) fail("Truncated OpenPGP partial body.");
          chunks.push(binary.subarray(pos, pos + chunkLength));
          chunkTotal += chunkLength;
          pos += chunkLength;
          continue;
        }
        break;
      }

      let finalLength: number;
      if (lengthByte < 192) {
        finalLength = lengthByte;
      } else if (lengthByte <= 223) {
        if (pos >= totalLength) fail("Truncated OpenPGP packet length.");
        finalLength = ((lengthByte - 192) << 8) + binary[pos++]! + 192;
      } else if (lengthByte === 255) {
        if (pos + 4 > totalLength) fail("Truncated OpenPGP packet length.");
        finalLength =
          ((binary[pos]! << 24) |
            (binary[pos + 1]! << 16) |
            (binary[pos + 2]! << 8) |
            binary[pos + 3]!) >>>
          0;
        pos += 4;
      } else {
        fail("Invalid OpenPGP packet length.");
        finalLength = 0;
      }

      if (finalLength > totalLength - pos) {
        fail("Truncated OpenPGP packet body.");
      }
      if (finalLength > 0) {
        chunks.push(binary.subarray(pos, pos + finalLength));
      }
      pos += finalLength;
      chunkTotal += finalLength;

      if (chunks.length === 0) {
        body = new Uint8Array(0);
      } else if (chunks.length === 1) {
        body = chunks[0]!;
      } else {
        body = new Uint8Array(chunkTotal);
        let offset = 0;
        for (const chunk of chunks) {
          body.set(chunk, offset);
          offset += chunk.length;
        }
      }
    } else {
      tag = (first >> 2) & 0x0f;
      if (tag === 0) fail("Invalid OpenPGP packet tag.");
      const lengthType = first & 0x03;
      let bodyLength: number;
      if (lengthType === 0) {
        if (pos >= totalLength) fail("Truncated OpenPGP packet length.");
        bodyLength = binary[pos++]!;
      } else if (lengthType === 1) {
        if (pos + 2 > totalLength) fail("Truncated OpenPGP packet length.");
        bodyLength = (binary[pos]! << 8) | binary[pos + 1]!;
        pos += 2;
      } else if (lengthType === 2) {
        if (pos + 4 > totalLength) fail("Truncated OpenPGP packet length.");
        bodyLength =
          ((binary[pos]! << 24) |
            (binary[pos + 1]! << 16) |
            (binary[pos + 2]! << 8) |
            binary[pos + 3]!) >>>
          0;
        pos += 4;
      } else {
        bodyLength = totalLength - pos;
      }
      if (bodyLength > totalLength - pos) {
        fail("Truncated OpenPGP packet body.");
      }
      body = binary.subarray(pos, pos + bodyLength);
      pos += bodyLength;
    }

    packets.push({ tag, body });
  }
  return packets;
}

interface KeyPacketInfo {
  version: number;
  algorithm: number;
  creation_time: number;
  fingerprint: string;
  key_id: string;
}

function malformed(message: string): never {
  throw new OpenPgpError("MALFORMED_PACKET", message);
}

function skipMpi(data: Uint8Array, offset: number): number {
  if (offset + 2 > data.length) malformed("Public key packet is missing an MPI.");
  const bits = (data[offset]! << 8) | data[offset + 1]!;
  if (bits === 0) malformed("Public key packet contains an empty MPI.");
  const byteLength = Math.ceil(bits / 8);
  const next = offset + 2 + byteLength;
  if (next > data.length) malformed("Public key packet contains a truncated MPI.");
  return next;
}

function skipOid(data: Uint8Array, offset: number): number {
  if (offset >= data.length) malformed("Public key packet is missing a curve OID.");
  const length = data[offset]!;
  if (length === 0) malformed("Public key packet contains an empty curve OID.");
  const next = offset + 1 + length;
  if (next > data.length) malformed("Public key packet contains a truncated curve OID.");
  return next;
}

function expectEnd(payload: Uint8Array, offset: number): void {
  if (offset !== payload.length) {
    malformed("Public key packet has unexpected trailing key material.");
  }
}

function skipMpis(payload: Uint8Array, count: number): void {
  let offset = 0;
  for (let i = 0; i < count; i += 1) offset = skipMpi(payload, offset);
  expectEnd(payload, offset);
}

/** Structural validation of the algorithm-specific public key material. */
function validateAlgorithmPayload(algorithm: number, payload: Uint8Array): void {
  switch (algorithm) {
    case 1: // RSA
    case 2: // RSA Encrypt-Only
    case 3: // RSA Sign-Only
      skipMpis(payload, 2);
      return;
    case 16: // ElGamal
      skipMpis(payload, 3);
      return;
    case 17: // DSA
      skipMpis(payload, 4);
      return;
    case 18: {
      // ECDH: OID, MPI (point), KDF parameters
      let offset = skipOid(payload, 0);
      offset = skipMpi(payload, offset);
      if (offset >= payload.length) malformed("ECDH public key is missing its KDF parameters.");
      const kdfLength = payload[offset]!;
      if (kdfLength === 0 || offset + 1 + kdfLength > payload.length) {
        malformed("ECDH public key has malformed KDF parameters.");
      }
      expectEnd(payload, offset + 1 + kdfLength);
      return;
    }
    case 19: // ECDSA
    case 22: {
      // EdDSA (legacy): OID, MPI (point)
      let offset = skipOid(payload, 0);
      offset = skipMpi(payload, offset);
      expectEnd(payload, offset);
      return;
    }
    case 25: // X25519
    case 27: // Ed25519
      if (payload.length !== 32) {
        malformed("Modern 255-bit public key material must be 32 bytes.");
      }
      return;
    case 26: // X448
      if (payload.length !== 56) {
        malformed("X448 public key material must be 56 bytes.");
      }
      return;
    case 28: // Ed448
      if (payload.length !== 57) {
        malformed("Ed448 public key material must be 57 bytes.");
      }
      return;
    default: {
      const expectedLength = algorithmPublicKeyMaterialLength(algorithm);
      if (expectedLength !== null) {
        if (payload.length !== expectedLength) {
          malformed(
            `${algorithmName(algorithm)} public key material must be ${expectedLength} bytes.`,
          );
        }
        return;
      }
      if (payload.length === 0) {
        malformed("Public key packet has no key material.");
      }
    }
  }
}

function parseKeyPacketBody(body: Uint8Array): KeyPacketInfo {
  if (body.length < 6) {
    throw new OpenPgpError("MALFORMED_PACKET", "Public key packet is too short.");
  }
  const version = body[0]!;
  if (version !== 4 && version !== 6) {
    throw new OpenPgpError("UNSUPPORTED_KEY_VERSION", `Unsupported public key version ${version}.`);
  }
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const creationTime = view.getUint32(1, false);
  const algorithm = body[5]!;
  if (algorithm === 0 || algorithm > 110) {
    throw new OpenPgpError("MALFORMED_PACKET", "Public key packet has an invalid public-key algorithm.");
  }

  if (version === 4) {
    if (body.length > 0xffff) {
      throw new OpenPgpError("MALFORMED_PACKET", "Public key packet is too large for a v4 fingerprint.");
    }
    validateAlgorithmPayload(algorithm, body.subarray(6));
    const prefixed = new Uint8Array(3 + body.length);
    prefixed[0] = 0x99;
    prefixed[1] = (body.length >> 8) & 0xff;
    prefixed[2] = body.length & 0xff;
    prefixed.set(body, 3);
    const fingerprint = toHex(sha1(prefixed)).toUpperCase();
    return {
      version,
      algorithm,
      creation_time: creationTime,
      fingerprint,
      key_id: fingerprint.slice(-16),
    };
  }

  if (body.length < 10) {
    throw new OpenPgpError("MALFORMED_PACKET", "v6 public key packet is too short.");
  }
  const materialLength = view.getUint32(6, false);
  if (materialLength !== body.length - 10) {
    throw new OpenPgpError("MALFORMED_PACKET", "v6 public key packet material length does not match.");
  }
  validateAlgorithmPayload(algorithm, body.subarray(10));
  const prefixed = new Uint8Array(5 + body.length);
  prefixed[0] = 0x9b;
  prefixed[1] = (body.length >>> 24) & 0xff;
  prefixed[2] = (body.length >>> 16) & 0xff;
  prefixed[3] = (body.length >>> 8) & 0xff;
  prefixed[4] = body.length & 0xff;
  prefixed.set(body, 5);
  const fingerprint = toHex(sha256(prefixed)).toUpperCase();
  return {
    version,
    algorithm,
    creation_time: creationTime,
    fingerprint,
    key_id: fingerprint.slice(0, 16),
  };
}

function isAsciiAlnum(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

const EMAIL_DELIMITER_CODES = new Set<number>([
  ...Array.from(" \t\r\n\f\v<>@(),;:\"[]"),
].map((char) => char.charCodeAt(0)));

function isLocalpartChar(code: number): boolean {
  if (code < 0x20 || code === 0x7f) return false;
  return !EMAIL_DELIMITER_CODES.has(code);
}

/**
 * Linear scanner for email addresses in a User ID. Delimiters mirror common
 * User ID punctuation; domains are validated label-by-label and length-capped
 * so malformed input cannot trigger backtracking or unbounded matches.
 */
export function extractEmails(uid: string): string[] {
  const emails: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < uid.length; i += 1) {
    if (uid[i] !== "@") continue;
    let start = i;
    while (start > 0 && isLocalpartChar(uid.charCodeAt(start - 1))) start -= 1;
    const local = uid.slice(start, i);
    if (
      local.length === 0 ||
      local.length > 64 ||
      local.startsWith(".") ||
      local.endsWith(".") ||
      local.includes("..")
    ) {
      continue;
    }

    let cursor = i + 1;
    if (cursor >= uid.length || !isAsciiAlnum(uid.charCodeAt(cursor))) continue;
    let domainEnd = cursor;
    let labelCount = 0;
    let valid = true;
    for (;;) {
      const labelStart = cursor;
      if (!isAsciiAlnum(uid.charCodeAt(cursor))) {
        valid = false;
        break;
      }
      while (cursor < uid.length) {
        const code = uid.charCodeAt(cursor);
        if (isAsciiAlnum(code) || code === 45) cursor += 1;
        else break;
      }
      const label = uid.slice(labelStart, cursor);
      if (label.length > 63 || label.endsWith("-")) {
        cursor = labelStart;
        if (labelCount === 0) valid = false;
        break;
      }
      domainEnd = cursor;
      labelCount += 1;
      if (
        cursor + 1 < uid.length &&
        uid[cursor] === "." &&
        isAsciiAlnum(uid.charCodeAt(cursor + 1))
      ) {
        cursor += 1;
        continue;
      }
      break;
    }
    if (!valid || labelCount === 0) continue;
    const domain = uid.slice(i + 1, domainEnd);
    if (domain.length === 0 || domain.length > 253) continue;
    const email = `${local}@${domain}`;
    if (email.length > 254) continue;
    const key = asciiLower(email);
    if (!seen.has(key)) {
      seen.add(key);
      emails.push(email);
    }
  }
  return emails;
}

/**
 * Parse and validate an OpenPGP public key (ASCII armored or binary).
 */
export function parsePublicKey(
  input: string | Uint8Array,
  options: { maxBytes?: number } = {},
): ParsedPublicKey {
  const maxBytes = options.maxBytes ?? MAX_KEY_BYTES;
  let binary: Uint8Array;
  if (typeof input === "string") {
    binary = decodeAsciiArmor(input, maxBytes);
  } else {
    if (!(input instanceof Uint8Array)) {
      throw new OpenPgpError("INVALID_ARMOR", "Key input must be an armored string or bytes.");
    }
    if (input.length === 0) {
      throw new OpenPgpError("NO_PUBLIC_KEY", "Key data is empty.");
    }
    if (input.length > maxBytes) {
      throw new OpenPgpError("TOO_LARGE", "Key exceeds the maximum allowed size.");
    }
    binary = input;
  }

  const packets = scanPackets(binary);
  let primary: KeyPacketInfo | null = null;
  const uids: string[] = [];
  const emails: string[] = [];
  const seenEmails = new Set<string>();
  const subkeys: OpenPgpSubkey[] = [];
  let uidPackets = 0;

  for (const packet of packets) {
    if (packet.tag === 5 || packet.tag === 7) {
      throw new OpenPgpError("SECRET_KEY", "Secret key packets are not accepted.");
    }
    if (packet.tag === 6) {
      if (primary !== null) {
        throw new OpenPgpError("MULTIPLE_PUBLIC_KEYS", "Multiple primary public keys are not accepted.");
      }
      primary = parseKeyPacketBody(packet.body);
      continue;
    }
    if (packet.tag === 14) {
      if (primary === null) {
        throw new OpenPgpError("MALFORMED_PACKET", "Subkey packet appears before the primary key.");
      }
      subkeys.push(parseKeyPacketBody(packet.body));
      continue;
    }
    if (packet.tag === 13) {
      uidPackets += 1;
      if (uidPackets > MAX_UIDS) {
        throw new OpenPgpError("INVALID_UID", "Key block contains too many User ID packets.");
      }
      if (packet.body.length === 0) {
        throw new OpenPgpError("INVALID_UID", "A User ID packet is empty.");
      }
      if (packet.body.length > MAX_UID_BYTES) {
        throw new OpenPgpError("INVALID_UID", "A User ID packet is too large.");
      }
      let uid: string;
      try {
        uid = new TextDecoder("utf-8", { fatal: true }).decode(packet.body);
      } catch {
        throw new OpenPgpError("INVALID_UTF8", "User ID packet is not valid UTF-8.");
      }
      if (/[\u0000-\u001f\u007f]/.test(uid)) {
        throw new OpenPgpError("INVALID_UID", "A User ID packet contains a control character.");
      }
      uids.push(uid);
      for (const email of extractEmails(uid)) {
        const key = asciiLower(email);
        if (!seenEmails.has(key)) {
          seenEmails.add(key);
          emails.push(email);
        }
      }
      continue;
    }
    if (packet.tag === 2 || packet.tag === 10 || packet.tag === 12 || packet.tag === 17 || packet.tag === 21) {
      continue;
    }
    throw new OpenPgpError("MALFORMED_PACKET", `Unexpected packet tag ${packet.tag} in public key block.`);
  }

  if (primary === null) {
    throw new OpenPgpError("NO_PUBLIC_KEY", "Key block does not contain a public key packet.");
  }

  return {
    binary,
    fingerprint: primary.fingerprint,
    key_id: primary.key_id,
    version: primary.version,
    algorithm: primary.algorithm,
    creation_time: primary.creation_time,
    uids,
    emails,
    subkeys,
    size: binary.length,
  };
}

export function keyMatchesAddress(parsed: ParsedPublicKey, localpart: string, domain: string): boolean {
  const expected = `${localpart}@${domain}`;
  return parsed.emails.some((email) => asciiLower(email) === asciiLower(expected));
}
