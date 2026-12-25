export type Band = "preferred" | "acceptable" | "legacy" | "prohibited";

export interface MixRow {
  id: string;
  label: string;
  detail: string;
  count: number;
  band: Band;
}

export interface Profile {
  id: string;
  name: string;
  count: number;
  platform: string;
  accepts: string;
  band: Band;
  note: string;
}

export interface Flag {
  id: string;
  label: string;
  count: number;
  total: number;
  band: Band;
  note: string;
}

export interface FindingRow {
  id: string;
  severity: "critical" | "high" | "moderate" | "info";
  title: string;
  detail: string;
}

export const FLEET = {
  engagement: "Harbourline Group — cipher mix",
  preparedFor: "Security architecture review",
  observed: "19 Dec 2026",
  modeNote:
    "Worked example, not a live capture. One hundred fictional HTTPS listeners. The algorithms and the way a mixed TLS list fails are ones this collector can observe. No IPsec, IKE, SSH, or firmware test is included, because this collector does not run those.",
  webServers: 100,
};

export const WEB_NEGOTIATED: MixRow[] = [
  {
    id: "tls-aes-128-pqc",
    label: "TLS_AES_128_GCM_SHA256 with X25519MLKEM768 preferred",
    detail:
      "TLS 1.3. The green fact is the hybrid key exchange, not AES-GCM. Eight are TLS 1.3 only. Three still accept TLS 1.0, TLS 1.1, CBC, and RSA key transport, so those hosts are high.",
    count: 11,
    band: "preferred",
  },
  {
    id: "tls-aes-128",
    label: "TLS_AES_128_GCM_SHA256",
    detail: "TLS 1.3, classical key exchange. Four support X25519MLKEM768 and still select X25519. The suite is not post-quantum.",
    count: 34,
    band: "acceptable",
  },
  {
    id: "ecdhe-rsa-128-gcm",
    label: "ECDHE-RSA-AES128-GCM-SHA256",
    detail: "TLS 1.2 only, or TLS 1.2 with static RSA also offered. AEAD and forward secrecy. No hybrid group is possible until TLS 1.3 is on.",
    count: 20,
    band: "acceptable",
  },
  {
    id: "tls-aes-256",
    label: "TLS_AES_256_GCM_SHA384",
    detail: "TLS 1.3, classical X25519 or P-256. AES-256-GCM is not a hybrid group.",
    count: 15,
    band: "acceptable",
  },
  {
    id: "ecdhe-ecdsa-128",
    label: "ECDHE-ECDSA-AES128-GCM-SHA256",
    detail: "TLS 1.2 only. ECDSA P-256 certificate. Strong suite, no path to a hybrid group.",
    count: 5,
    band: "acceptable",
  },
  {
    id: "ecdhe-rsa-256-gcm",
    label: "ECDHE-RSA-AES256-GCM-SHA384",
    detail: "TLS 1.2 only. AEAD, ECDHE, RSA-2048 certificate.",
    count: 3,
    band: "acceptable",
  },
  {
    id: "chacha",
    label: "TLS_CHACHA20_POLY1305_SHA256",
    detail: "TLS 1.3 AEAD. These three still accept CBC on TLS 1.2 and do not prefer a hybrid group. ChaCha20-Poly1305 is not a FIPS cipher.",
    count: 3,
    band: "acceptable",
  },
  {
    id: "rsa-gcm",
    label: "AES128-GCM-SHA256",
    detail: "Static RSA key transport. AEAD, but no forward secrecy. A recorded handshake decrypts later with the server key.",
    count: 2,
    band: "legacy",
  },
  {
    id: "ecdhe-sha",
    label: "ECDHE-RSA-AES128-SHA",
    detail: "CBC and HMAC-SHA1. TLS 1.0 is also still accepted on these four. SP 800-52 Rev. 2 wants AEAD.",
    count: 4,
    band: "prohibited",
  },
  {
    id: "rsa-sha",
    label: "AES128-SHA",
    detail: "Static RSA, CBC, HMAC-SHA1, and TLS 1.0. 3DES is also still offered.",
    count: 2,
    band: "prohibited",
  },
  {
    id: "3des",
    label: "DES-CBC3-SHA",
    detail: "Best suite on this server, not a leftover. RSA-1024, SHA-1 signature, TLS 1.0.",
    count: 1,
    band: "prohibited",
  },
];

export const WEB_PROFILES: Profile[] = [
  {
    id: "web-a",
    name: "Hybrid preferred, nothing weaker left",
    count: 8,
    platform: "Current reverse proxies",
    accepts: "TLS 1.3 only. TLS_AES_128_GCM_SHA256. X25519MLKEM768 preferred. ECDSA P-256 certificate, which is not a cipher and is not post-quantum.",
    band: "preferred",
    note: "Low only because nothing weaker is still accepted. The certificate is still classical.",
  },
  {
    id: "web-g",
    name: "Hybrid preferred, legacy still accepted",
    count: 3,
    platform: "Current edge, old protocols left on",
    accepts:
      "A current client gets TLS 1.3 and the server prefers X25519MLKEM768. The same listener still completes TLS 1.0 and 1.1 with ECDHE-RSA-AES128-SHA, plus RSA key transport with AES128-SHA (RSA-2048). 3DES is not offered. TLS 1.3 presents an ECDSA P-256 leaf. The RSA handshake presents RSA-2048. Neither certificate is SHA-1.",
    band: "prohibited",
    note: "The hybrid row is green. The host is high. Preferring X25519MLKEM768 does not deprecate TLS 1.0, CBC, or RSA key transport.",
  },
  {
    id: "web-b",
    name: "TLS 1.3, classical",
    count: 24,
    platform: "Modern app tiers",
    accepts: "TLS 1.3 and TLS 1.2 AEAD only. No CBC. Four also support X25519MLKEM768 and do not prefer it.",
    band: "acceptable",
    note: "Classical floor is in good shape. Supporting the hybrid without preferring it is not green. Quantum exposure is the remaining gap.",
  },
  {
    id: "web-c",
    name: "TLS 1.3, CBC still offered",
    count: 28,
    platform: "Default vendor builds",
    accepts: "A current client gets TLS 1.3 AEAD. TLS 1.2 still offers ECDHE-RSA-AES128-SHA and ECDHE-RSA-AES256-SHA. Those are CBC with forward secrecy, not RSA key transport.",
    band: "legacy",
    note: "Looks modern in a browser. An old client, or a scanner, still finishes on CBC.",
  },
  {
    id: "web-d",
    name: "TLS 1.2 AEAD only",
    count: 19,
    platform: "Older Java, appliances, internal apps",
    accepts: "ECDHE plus AES-GCM. No TLS 1.3, no CBC, no static RSA.",
    band: "acceptable",
    note: "Acceptable today. Hybrid ML-KEM groups exist only in TLS 1.3, so this class cannot start the post-quantum transition in place.",
  },
  {
    id: "web-e",
    name: "Static RSA still offered",
    count: 11,
    platform: "Older IIS and appliance TLS",
    accepts: "Prefers ECDHE-GCM on 9. Two have no ECDHE at all. All 11 still accept RSA key transport and a CBC suite.",
    band: "legacy",
    note: "No forward secrecy on the suites a passive attacker wants.",
  },
  {
    id: "web-f",
    name: "TLS 1.0 and CBC",
    count: 7,
    platform: "Partner portals and one forgotten appliance",
    accepts: "TLS 1.0 and 1.1. CBC-SHA. Three still offer 3DES. One of those three has 3DES as its best suite.",
    band: "prohibited",
    note: "This is the tail that sets the estate grade. Seven servers, not a rounding error.",
  },
];

export const WEB_FLAGS: Flag[] = [
  { id: "tls13", label: "TLS 1.3 offered", count: 63, total: 100, band: "acceptable", note: "Required before any hybrid group can be negotiated. TLS 1.3 by itself is not post-quantum." },
  { id: "tls12", label: "TLS 1.2 offered", count: 92, total: 100, band: "acceptable", note: "Eight hybrid edges are TLS 1.3 only. The other three that prefer the hybrid still speak 1.2, and so does everyone else." },
  { id: "hybrid-pref", label: "X25519MLKEM768 preferred", count: 11, total: 100, band: "preferred", note: "Eight are TLS 1.3 only. Three also accept TLS 1.0, CBC, and RSA key transport. Preferring the hybrid does not retire those." },
  { id: "hybrid-sup", label: "Hybrid supported, not preferred", count: 4, total: 100, band: "acceptable", note: "Inside the TLS 1.3 classical class. A client that does not insist will not get it. This row is not green." },
  { id: "cbc", label: "CBC suite still offered", count: 49, total: 100, band: "prohibited", note: "28 with classical TLS 1.3 in front, 3 that prefer the hybrid and still offer CBC, 11 with static RSA, 7 legacy." },
  { id: "static", label: "RSA key transport still offered", count: 17, total: 100, band: "legacy", note: "11 older web servers, 3 hybrid-preferred edges that still complete AES128-SHA, 2 more AES128-SHA, and the 3DES appliance." },
  { id: "tls10", label: "TLS 1.0 still accepted", count: 10, total: 100, band: "prohibited", note: "Same ten also accept TLS 1.1. Seven are legacy portals. Three prefer X25519MLKEM768 and still complete TLS 1.0." },
  { id: "3des", label: "3DES still offered", count: 3, total: 100, band: "prohibited", note: "One of them has nothing stronger." },
  { id: "sha1cert", label: "SHA-1 or RSA under 2048", count: 1, total: 100, band: "prohibited", note: "The 3DES appliance. RSA-1024, sha1WithRSAEncryption." },
];

export const FINDINGS: FindingRow[] = [
  {
    id: "3des",
    severity: "critical",
    title: "3DES is still a way to finish the handshake",
    detail:
      "One web server will only complete as DES-CBC3-SHA, with an RSA-1024 SHA-1 certificate. Two more still offer 3DES beside a stronger suite.",
  },
  {
    id: "tls10",
    severity: "critical",
    title: "TLS 1.0 is still accepted",
    detail:
      "Seven web servers complete TLS 1.0 with nothing modern in front. Three more prefer X25519MLKEM768 and still complete TLS 1.0. The same ten accept TLS 1.1. RFC 8996 prohibits both. The hybrid group does not retire them.",
  },
  {
    id: "bulk",
    severity: "moderate",
    title: "The bulk of the debt is CBC and static RSA",
    detail:
      "Forty-nine of the 100 servers still offer a CBC suite. Seventeen will do RSA key transport. A browser hides this. An inventory does not.",
  },
  {
    id: "tls13",
    severity: "moderate",
    title: "TLS 1.3 is missing where a hybrid group would have to live",
    detail:
      "Thirty-seven servers do not offer TLS 1.3, so X25519MLKEM768 and SecP384r1MLKEM1024 are impossible there. TLS 1.2 with ECDHE-GCM can still be classically acceptable. It cannot start the post-quantum key-exchange transition.",
  },
  {
    id: "hybrid",
    severity: "info",
    title: "Hybrid coverage is real and thin",
    detail:
      "Eleven servers prefer X25519MLKEM768. Eight of those are TLS 1.3 only, which is the low grade. Three prefer the hybrid and still accept TLS 1.0, CBC, and static-RSA key transport: the hybrid row is green and the host is high. Four more support the hybrid and do not prefer it, so that row is not green. AES-GCM is not what makes a row green. The certificate is still classical. SecP384r1MLKEM1024 is a separate RFC 10024 hybrid this collector can test. It is not CNSA 2.0 compliance, and this example does not invent that result.",
  },
];

export const ACTIONS: { when: string; text: string }[] = [
  {
    when: "This week",
    text: "Remove TLS 1.0, TLS 1.1, 3DES, and the SHA-1 certificate. That is ten servers for the old protocols, and one of them is the RSA-1024 appliance. Three of those servers already prefer a hybrid group. Deprecate and remove the old protocols anyway.",
  },
  {
    when: "This month",
    text: "Deprecate and remove CBC and RSA key transport. Forty-nine servers still offer CBC. Seventeen still complete static RSA. A GCM suite in the same list does not retire them.",
  },
  {
    when: "By the end of 2027",
    text: "Prefer X25519MLKEM768 on the TLS 1.3 servers that do not prefer it today, and remove TLS 1.0, CBC, and RSA key transport from the three that already prefer it. A national-security system also plans for SecP384r1MLKEM1024. That is the same TLS test, not a Cisco cipher. This example does not invent that result.",
  },
  {
    when: "Separate project",
    text: "Signatures. Nothing here uses ML-DSA or SLH-DSA. Inventory the certificates after the key exchange is hybrid. Firmware signatures and code signing are in the NSA inventory and are not a TLS handshake.",
  },
];

function total(rows: { count: number }[]): number {
  return rows.reduce((sum, row) => sum + row.count, 0);
}

function expect(got: number, want: number, label: string): void {
  if (got !== want) throw new Error(`${label} sums to ${got}, expected ${want}`);
}

expect(total(WEB_NEGOTIATED), FLEET.webServers, "web negotiated");
expect(total(WEB_PROFILES), FLEET.webServers, "web profiles");
