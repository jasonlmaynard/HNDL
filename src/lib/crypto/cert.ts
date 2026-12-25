import { X509Certificate } from "node:crypto";
import { checkServerIdentity, type DetailedPeerCertificate, type PeerCertificate } from "node:tls";
import type { CertificateFacts, ChainLink } from "./types";

const OID_NAMES: Record<string, string> = {
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
  "1.2.840.113549.1.1.10": "RSASSA-PSS",
  "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.2.840.10045.2.1": "ecPublicKey",
  "1.3.101.110": "X25519",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
};

function derLength(buf: Buffer, offset: number): { len: number; next: number } | null {
  if (offset >= buf.length) return null;
  const first = buf[offset];
  if (first < 0x80) return { len: first, next: offset + 1 };
  const count = first & 0x7f;
  if (count === 0 || count > 4 || offset + 1 + count > buf.length) return null;
  let len = 0;
  for (let i = 0; i < count; i++) len = (len << 8) | buf[offset + 1 + i];
  return { len, next: offset + 1 + count };
}

function decodeOid(bytes: Buffer): string {
  if (!bytes.length) return "";
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let value = 0;
  for (let i = 1; i < bytes.length; i++) {
    value = (value << 7) | (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join(".");
}

/** Signature algorithm OID from a DER certificate, outside the TBS blob. */
export function signatureOid(der: Buffer): string | null {
  if (der[0] !== 0x30) return null;
  const outer = derLength(der, 1);
  if (!outer) return null;
  let next = outer.next;
  if (der[next] !== 0x30) return null;
  const tbs = derLength(der, next + 1);
  if (!tbs) return null;
  next = tbs.next + tbs.len;
  if (der[next] !== 0x30) return null;
  const alg = derLength(der, next + 1);
  if (!alg || der[alg.next] !== 0x06) return null;
  const oid = derLength(der, alg.next + 1);
  if (!oid) return null;
  return decodeOid(der.subarray(oid.next, oid.next + oid.len));
}

export function oidName(oid: string | null): string {
  if (!oid) return "unknown";
  return OID_NAMES[oid] ?? oid;
}

function dn(value: PeerCertificate["subject"] | undefined): string {
  if (!value) return "";
  const parts: string[] = [];
  for (const [key, raw] of Object.entries(value)) {
    const vals = Array.isArray(raw) ? raw : [raw];
    for (const v of vals) parts.push(`${key}=${v}`);
  }
  return parts.join(", ") || "(empty subject)";
}

function sanList(cert: PeerCertificate): string[] {
  const raw = cert.subjectaltname;
  if (!raw) return [];
  return raw
    .split(", ")
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseDate(value: string | undefined): string | null {
  if (!value) return null;
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) return null;
  return new Date(ms).toISOString();
}

function daysUntil(iso: string | null): number | null {
  if (!iso) return null;
  return Math.floor((Date.parse(iso) - Date.now()) / 86_400_000);
}

function describeKey(der: Buffer): { algorithm: string; bits: number | null; curve: string | null } {
  try {
    const x509 = new X509Certificate(der);
    const key = x509.publicKey;
    const details = key.asymmetricKeyDetails ?? {};
    const type = key.asymmetricKeyType ?? "unknown";
    if (type === "rsa") {
      return { algorithm: "RSA", bits: details.modulusLength ?? null, curve: null };
    }
    if (type === "ec") {
      const curve = details.namedCurve ?? null;
      const bits =
        curve === "prime256v1" || curve === "P-256"
          ? 256
          : curve === "secp384r1" || curve === "P-384"
            ? 384
            : curve === "secp521r1" || curve === "P-521"
              ? 521
              : curve === "secp224r1"
                ? 224
                : null;
      return { algorithm: "EC", bits, curve };
    }
    if (type === "ed25519") return { algorithm: "Ed25519", bits: 256, curve: "Ed25519" };
    if (type === "ed448") return { algorithm: "Ed448", bits: 448, curve: "Ed448" };
    return { algorithm: type, bits: null, curve: null };
  } catch {
    return { algorithm: "unknown", bits: null, curve: null };
  }
}

function linkFrom(cert: PeerCertificate): ChainLink {
  const raw = cert.raw;
  const key = raw ? describeKey(raw) : { algorithm: "unknown", bits: cert.bits ?? null, curve: cert.nistCurve ?? null };
  const oid = raw ? signatureOid(raw) : null;
  return {
    subject: dn(cert.subject),
    issuer: dn(cert.issuer),
    signatureAlgorithm: oidName(oid),
    keyAlgorithm: key.algorithm,
    bits: key.bits ?? (typeof cert.bits === "number" ? cert.bits : null),
    curve: key.curve ?? cert.nistCurve ?? cert.asn1Curve ?? null,
    notAfter: parseDate(cert.valid_to),
  };
}

export function readCertificate(
  leaf: PeerCertificate,
  identityHost: string,
  trusted: boolean,
): CertificateFacts {
  const chain: ChainLink[] = [];
  const seen = new Set<string>();
  let current: DetailedPeerCertificate | undefined = leaf as DetailedPeerCertificate;
  while (current.raw && current.fingerprint256 && !seen.has(current.fingerprint256)) {
    seen.add(current.fingerprint256);
    chain.push(linkFrom(current));
    const issuer: DetailedPeerCertificate | undefined = current.issuerCertificate;
    if (!issuer?.fingerprint256 || issuer.fingerprint256 === current.fingerprint256) break;
    current = issuer;
  }

  const leafLink = chain[0];
  const notAfter = leafLink?.notAfter ?? parseDate(leaf.valid_to);
  const notBefore = parseDate(leaf.valid_from);
  let nameError: string | null = null;
  try {
    const mismatch = checkServerIdentity(identityHost, leaf);
    if (mismatch) nameError = mismatch.message;
  } catch (error) {
    nameError = error instanceof Error ? error.message : "name check failed";
  }

  const selfSigned =
    chain.length <= 1 &&
    dn(leaf.subject).toLowerCase() === dn(leaf.issuer).toLowerCase();

  return {
    subject: leafLink?.subject ?? dn(leaf.subject),
    issuer: leafLink?.issuer ?? dn(leaf.issuer),
    san: sanList(leaf),
    notBefore,
    notAfter,
    daysRemaining: daysUntil(notAfter),
    keyAlgorithm: leafLink?.keyAlgorithm ?? "unknown",
    bits: leafLink?.bits ?? null,
    curve: leafLink?.curve ?? null,
    signatureAlgorithm: leafLink?.signatureAlgorithm ?? "unknown",
    fingerprint256: leaf.fingerprint256 ?? "",
    selfSigned,
    trusted,
    nameOk: nameError == null,
    nameError,
    chain,
  };
}
