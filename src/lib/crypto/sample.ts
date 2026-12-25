import { composeAssessment } from "./policy";
import type { CertificateFacts, HostResult } from "./types";

function cert(partial: Partial<CertificateFacts> & Pick<CertificateFacts, "subject" | "keyAlgorithm" | "signatureAlgorithm">): CertificateFacts {
  return {
    issuer: "CN=Northwind Issuing CA, O=Northwind Mutual",
    san: [],
    notBefore: "2025-11-01T00:00:00.000Z",
    notAfter: "2027-02-01T00:00:00.000Z",
    daysRemaining: 400,
    bits: null,
    curve: null,
    fingerprint256: "00",
    selfSigned: false,
    trusted: true,
    nameOk: true,
    nameError: null,
    chain: [],
    ...partial,
  };
}

function host(partial: Partial<HostResult> & Pick<HostResult, "host">): HostResult {
  return {
    input: partial.host,
    port: 443,
    ip: "203.0.113.10",
    reachable: true,
    refused: false,
    error: null,
    protocols: { tls10: "no", tls11: "no", tls12: "yes", tls13: "yes" },
    negotiatedProtocol: "TLSv1.3",
    negotiatedCipher: "TLS_AES_128_GCM_SHA256",
    tls12Cipher: "ECDHE-ECDSA-AES128-GCM-SHA256",
    keyExchange: "X25519",
    alpn: "h2",
    acceptsCbc: false,
    acceptsRsaKeyTransport: false,
    accepts3des: false,
    pqc: {
      x25519mlkem768: "absent",
      secp256r1mlkem768: "absent",
      secp384r1mlkem1024: "absent",
      selectedGroup: "X25519",
    },
    certificate: cert({
      subject: `CN=${partial.host}`,
      keyAlgorithm: "EC",
      bits: 256,
      curve: "prime256v1",
      signatureAlgorithm: "ecdsa-with-SHA256",
      san: [`DNS:${partial.host}`],
    }),
    ...partial,
  };
}

const hosts: HostResult[] = [
  host({
    host: "www.northwind.example",
    ip: "203.0.113.10",
    protocols: { tls10: "no", tls11: "no", tls12: "no", tls13: "yes" },
    keyExchange: "X25519MLKEM768 (preferred)",
    pqc: {
      x25519mlkem768: "preferred",
      secp256r1mlkem768: "absent",
      secp384r1mlkem1024: "absent",
      selectedGroup: "X25519MLKEM768",
    },
  }),
  host({
    host: "edge.northwind.example",
    ip: "203.0.113.20",
    protocols: { tls10: "no", tls11: "no", tls12: "yes", tls13: "no" },
    negotiatedProtocol: "TLSv1.2",
    negotiatedCipher: "ECDHE-RSA-AES128-GCM-SHA256",
    tls12Cipher: "ECDHE-RSA-AES128-GCM-SHA256",
    keyExchange: "X25519",
    acceptsCbc: true,
    pqc: {
      x25519mlkem768: "absent",
      secp256r1mlkem768: "absent",
      secp384r1mlkem1024: "absent",
      selectedGroup: null,
    },
    certificate: cert({
      subject: "CN=edge.northwind.example, O=Northwind Mutual",
      keyAlgorithm: "RSA",
      bits: 2048,
      signatureAlgorithm: "sha256WithRSAEncryption",
      san: ["DNS:edge.northwind.example"],
      fingerprint256: "11",
    }),
  }),
  host({
    host: "vpn.northwind.example",
    ip: "203.0.113.30",
    protocols: { tls10: "yes", tls11: "yes", tls12: "yes", tls13: "no" },
    negotiatedProtocol: "TLSv1.2",
    negotiatedCipher: "ECDHE-RSA-AES128-GCM-SHA256",
    tls12Cipher: "ECDHE-RSA-AES128-SHA",
    keyExchange: "prime256v1",
    acceptsCbc: true,
    acceptsRsaKeyTransport: true,
    accepts3des: true,
    certificate: cert({
      subject: "CN=vpn.northwind.example",
      keyAlgorithm: "RSA",
      bits: 2048,
      signatureAlgorithm: "sha256WithRSAEncryption",
      san: ["DNS:vpn.northwind.example"],
      fingerprint256: "22",
    }),
  }),
  host({
    host: "legacy.partner.example",
    ip: "198.51.100.40",
    protocols: { tls10: "yes", tls11: "yes", tls12: "yes", tls13: "no" },
    negotiatedProtocol: "TLSv1.0",
    negotiatedCipher: "AES128-SHA",
    tls12Cipher: "AES128-SHA",
    keyExchange: "RSA",
    acceptsCbc: true,
    acceptsRsaKeyTransport: true,
    accepts3des: false,
    certificate: cert({
      subject: "CN=legacy.partner.example",
      issuer: "CN=legacy.partner.example",
      keyAlgorithm: "RSA",
      bits: 1024,
      signatureAlgorithm: "sha1WithRSAEncryption",
      san: ["DNS:old.partner.example"],
      fingerprint256: "33",
      selfSigned: true,
      trusted: false,
      nameOk: false,
      nameError: "Hostname/IP does not match certificate's altnames",
      daysRemaining: -40,
      notAfter: "2026-11-09T00:00:00.000Z",
    }),
  }),
];

export const SAMPLE_ID = "illustrative-northwind";

export function sampleAssessment() {
  return composeAssessment({
    id: SAMPLE_ID,
    mode: "illustrative",
    engagement: "Northwind Mutual — external edge",
    preparedFor: "Chief Information Security Officer",
    shelfLife: "multi",
    createdAt: "2026-12-19T15:00:00.000Z",
    collector: "hosted",
    attestation: null,
    hosts,
  });
}
