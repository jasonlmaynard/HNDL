import type { HostResult } from "./types";
import { WEB_PROFILES } from "./fleet-mix";

export type BoardRisk = "high" | "medium" | "low";
export type BoardFamily = "web" | "cisco" | "fortinet" | "scanned";
export type BoardSource = "scan" | "example";

export interface BoardAsset {
  id: string;
  hostname: string;
  ip: string;
  service: string;
  ciphers: string;
  /** Enabled and refused controls, then each accepted suite. */
  checks?: CipherCheck[];
  /** Calls stored with a live assessment. Example rows have none. */
  commands?: string[];
  risk: BoardRisk;
  recommendation: string;
  family: BoardFamily;
}

export interface CipherCheck {
  enabled: boolean;
  label: string;
  risk: BoardRisk | null;
  /** True only when this row is a hybrid post-quantum key exchange the peer would actually use. */
  pqc?: boolean;
  /** retire: remove it. keep: TLS 1.2 stays for named clients. hold: CBC, after those clients are named. prefer: keep the hybrid and select it. */
  action?: "retire" | "prefer" | "keep" | "hold";
}

export interface RecGroup {
  risk: BoardRisk;
  text: string;
  count: number;
  hosts: string[];
}

const RISK_RANK: Record<BoardRisk, number> = { high: 0, medium: 1, low: 2 };

export function riskLabel(risk: BoardRisk): string {
  if (risk === "high") return "High";
  if (risk === "medium") return "Medium";
  return "Low";
}

export function countRisks(assets: BoardAsset[]): Record<BoardRisk, number> {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const asset of assets) counts[asset.risk] += 1;
  return counts;
}

export function recommendationGroups(assets: BoardAsset[]): RecGroup[] {
  const map = new Map<string, RecGroup>();
  for (const asset of assets) {
    const key = `${asset.risk}\0${asset.recommendation}`;
    const existing = map.get(key);
    if (existing) {
      existing.count += 1;
      existing.hosts.push(asset.hostname);
    } else map.set(key, { risk: asset.risk, text: asset.recommendation, count: 1, hosts: [asset.hostname] });
  }
  return [...map.values()].sort((a, b) => RISK_RANK[a.risk] - RISK_RANK[b.risk] || b.count - a.count);
}

export function describeBoard(assets: BoardAsset[], source: BoardSource): string[] {
  const counts = countRisks(assets);
  const noun = assets.length === 1 ? "service" : "services";
  if (!assets.length) {
    return ["Nothing was in scope, so there is no priority to brief."];
  }
  const lines = [
    `${assets.length} ${noun}. ${counts.high} high, ${counts.medium} medium, ${counts.low} low. Red is what the board should fund this quarter. Orange is the post-quantum program. Blue is sustain, and it is not a finished migration.`,
    "High means the service fails a rule that already applies: TLS 1.0 or 1.1, 3DES, SHA-1, a key under RSA-2048, or RSA key transport with no forward secrecy. Post-quantum readiness does not start on a broken protocol. Say that first.",
    "Medium means the service can stay up, and the post-quantum job is not finished. TLS 1.3 may be missing, the browser hybrid may not be the group clients finish on, or a weaker suite may still sit beside a strong one. Accepting SecP384r1MLKEM1024 is post-quantum key establishment. Do not call that host non-compliant, and do not remove that group. Add X25519MLKEM768 if browsers must negotiate a hybrid. Do not remove TLS 1.2, or any other suite, until you know which clients still need it. Aim the program at the end of 2027. CNSSP 15 requires CNSA 2.0 in new U.S. national-security purchases from 1 January 2027. Canadian departments update Phase 2 plans by 1 April 2027. NIST’s own pilot closes 31 December 2027. IR 8547, finalized 27 October 2026, still deprecates classical key establishment after 2030 and disallows it after 2035.",
    "Low means the key exchange is already hybrid and no weaker proposal was left in the list. The certificate is still classical. Do not minute these rows as PQC complete. Signatures, ML-DSA or SLH-DSA, are the next decision, on a later clock.",
    "A green row is the hybrid this listener selected. AES-GCM is not that row. Green does not cancel a removal. Remove TLS 1.0, TLS 1.1, and static RSA. Keep TLS 1.2 for named clients. Do not remove a hybrid that finished.",
    "Every listener that completes TLS 1.3 gets the same hybrid handshakes. A listener that does not is untested, not a hybrid failure. X25519MLKEM768 is the hybrid browsers negotiate. SecP384r1MLKEM1024 is ML-KEM-1024 in that same test. A finished hybrid is hybrid key establishment on this path, the Harvest Now, Decrypt Later outcome available today. A classical certificate is expected. It is not a post-quantum system.",
  ];
  if (source === "scan") {
    lines.push(
      "These ratings were computed from TLS handshakes on TCP. The commands for each host are listed with that host. A website test pins the address, then opens version-pinned connects for TLS 1.3, 1.2, 1.1 and 1.0. If anything older than TLS 1.3 completes, it offers a CBC list, a static-RSA key-transport list, and the suite catalog at that version. 3DES is not in the catalog, so it is untested, not a pass. If TLS 1.3 completes, Node's OpenSSL 3.5 finishes the hybrid handshakes for X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024 (0x11ED). The openssl command is not used. IKE, SSH, firmware signatures, and code signing are not tested.",
    );
  } else {
    lines.push(
      "This pack is 100 fictional HTTPS listeners. The failure modes are ones this collector can observe on TLS. No command was run. IKE, SSH, firmware signatures, and code signing are not in this example.",
    );
  }
  return lines;
}

function sha1(name: string): boolean {
  return /sha-?1([^0-9]|$)/i.test(name);
}

function legacyOpen(host: HostResult): boolean {
  return host.protocols.tls10 === "yes" || host.protocols.tls11 === "yes" || !!host.accepts3des || !!host.acceptsRsaKeyTransport;
}

function suiteRisk(name: string): BoardRisk | null {
  if (/3DES|DES-CBC3|^DES-|^DHE-|^DH-|^ECDH-/i.test(name)) return "high";
  if (/^AES/i.test(name)) return "high";
  return /SHA$|SHA256$|SHA384$/i.test(name) && !/GCM|CHACHA|POLY1305/i.test(name) ? "medium" : null;
}

/** Checked means this collector got that answer. A missing suite is not listed. */
export function cipherChecks(host: HostResult): CipherCheck[] {
  if (!host.reachable || host.refused) return [];
  const rows: CipherCheck[] = [];
  const hybrid = host.pqc.x25519mlkem768;
  const protocols: [string, HostResult["protocols"]["tls13"], BoardRisk | null][] = [
    ["TLS 1.3", host.protocols.tls13, null],
    ["TLS 1.2", host.protocols.tls12, null],
    ["TLS 1.1", host.protocols.tls11, "high"],
    ["TLS 1.0", host.protocols.tls10, "high"],
  ];
  for (const [label, state, risk] of protocols) {
    if (state === "unknown") continue;
    const enabled = state === "yes";
    const action = enabled && label === "TLS 1.2" ? "keep" : enabled && risk ? "retire" : undefined;
    rows.push({ enabled, label, risk: enabled ? risk : null, action });
  }
  if (hybrid === "preferred" || hybrid === "supported" || hybrid === "available" || (hybrid === "absent" && host.protocols.tls13 === "yes")) {
    if (hybrid === "preferred") {
      rows.push({ enabled: true, label: "X25519MLKEM768 (0x11ec) selected, handshake completed", risk: null, pqc: true });
    } else if (hybrid === "available") {
      rows.push({
        enabled: true,
        label: "X25519MLKEM768 (0x11ec) handshake completed. Selection against X25519 was not measured",
        risk: "medium",
        action: "prefer",
      });
    } else if (hybrid === "supported") {
      const selected = host.pqc.selectedGroup;
      rows.push({
        enabled: true,
        label:
          !selected || selected === "X25519"
            ? "X25519MLKEM768 (0x11ec) handshake completed. Still finishes on X25519 (0x001d) when that share is offered"
            : `X25519MLKEM768 (0x11ec) handshake completed. This offer selected ${selected}`,
        risk: "medium",
        action: "prefer",
      });
    } else {
      rows.push({ enabled: false, label: "X25519MLKEM768 (0x11ec)", risk: "medium" });
    }
  }
  if (host.protocols.tls13 === "yes") {
    const kem1024 = host.pqc.secp384r1mlkem1024;
    const kem256 = host.pqc.secp256r1mlkem768;
    rows.push({
      enabled: kem1024 === "supported",
      label:
        kem1024 === "supported"
          ? "SecP384r1MLKEM1024 (0x11ed) established. ML-KEM-1024 with P-384, above the recommended parameter. Not CNSA 2.0 compliance."
          : kem1024 === "untested"
            ? "SecP384r1MLKEM1024 (0x11ed) not measured"
            : "SecP384r1MLKEM1024 (0x11ed)",
      risk: null,
      pqc: kem1024 === "supported",
    });
    rows.push({
      enabled: kem256 === "supported",
      label:
        kem256 === "supported"
          ? "SecP256r1MLKEM768 (0x11eb) established. Same ML-KEM-768 size, on P-256. Not the Recommended group."
          : kem256 === "untested"
            ? "SecP256r1MLKEM768 (0x11eb) not measured"
            : "SecP256r1MLKEM768 (0x11eb)",
      risk: null,
      pqc: kem256 === "supported",
    });
  }
  if (host.acceptsCbc != null) {
    rows.push({
      enabled: host.acceptsCbc,
      label: "CBC",
      risk: host.acceptsCbc ? "medium" : null,
      action: host.acceptsCbc ? "hold" : undefined,
    });
  }
  if (host.acceptsRsaKeyTransport != null) {
    rows.push({
      enabled: host.acceptsRsaKeyTransport,
      label: "RSA key transport",
      risk: host.acceptsRsaKeyTransport ? "high" : null,
      action: host.acceptsRsaKeyTransport ? "retire" : undefined,
    });
  }
  if (host.accepts3des != null) {
    rows.push({
      enabled: host.accepts3des,
      label: "3DES",
      risk: host.accepts3des ? "high" : null,
      action: host.accepts3des ? "retire" : undefined,
    });
  }
  for (const suite of host.ciphers ?? []) {
    const mark = suite.note === "negotiated" ? "negotiated" : suite.note === "weak" ? "weak" : "";
    const risk = suiteRisk(suite.name);
    rows.push({
      enabled: true,
      label: mark ? `${suite.protocol}  ${suite.name}  ${mark}` : `${suite.protocol}  ${suite.name}`,
      risk,
      action: risk ? "retire" : undefined,
    });
  }
  return rows;
}

export function cipherActionNote(row: CipherCheck): string | null {
  if (!row.enabled || !row.action) return null;
  if (row.action === "prefer") return "Prefer. Do not remove";
  if (row.action === "keep") return "Keep for named clients";
  if (row.action === "hold") return "Remove after clients are named";
  return "Remove";
}

export function cipherCheckText(rows: CipherCheck[]): string {
  return rows
    .map((row) => {
      const mark = row.enabled ? "[x]" : "[ ]";
      const pqc = row.pqc && row.enabled ? "  PQC" : "";
      const risk = row.risk ? `  ${riskLabel(row.risk).toUpperCase()}` : "";
      const note = cipherActionNote(row);
      return `${mark} ${row.label}${pqc}${risk}${note ? `  — ${note}` : ""}`;
    })
    .join("\n");
}

function joinList(items: string[]): string {
  if (items.length <= 1) return items[0] ?? "";
  return `${items.slice(0, -1).join(", ")}, and ${items[items.length - 1]}`;
}

/** Short actions from this listener only. The same observations produce the same text. */
function recommendationFor(host: HostResult): string {
  const parts: string[] = [];
  const pqc = host.pqc;
  const remove: string[] = [];
  const finiteField = (host.ciphers ?? []).some((suite) => /^(DHE|DH)-/i.test(suite.name));
  if (host.protocols.tls10 === "yes") remove.push("TLS 1.0");
  if (host.protocols.tls11 === "yes") remove.push("TLS 1.1");
  if (host.acceptsRsaKeyTransport === true) remove.push("static-RSA key transport");
  if (host.accepts3des === true) remove.push("3DES");
  if (finiteField) remove.push("finite-field Diffie-Hellman");
  if (remove.length) parts.push(`Remove ${joinList(remove)}.`);
  if (host.acceptsCbc === true) parts.push("Remove CBC after the clients that still need it are named.");

  if (host.protocols.tls13 === "unknown") parts.push("TLS 1.3 did not complete. Rescan.");
  else if (host.protocols.tls13 !== "yes") parts.push("Move to TLS 1.3.");
  else if (host.protocols.tls12 === "yes") parts.push("Keep TLS 1.2 only for named clients.");

  if (host.protocols.tls13 === "yes" && pqc.x25519mlkem768 === "preferred") {
    parts.push("Hybrid X25519MLKEM768 is selected. Do not remove it.");
  } else if (host.protocols.tls13 === "yes" && pqc.x25519mlkem768 === "supported") {
    parts.push("Prefer X25519MLKEM768. Do not remove it.");
  } else if (host.protocols.tls13 === "yes" && pqc.x25519mlkem768 === "available") {
    parts.push("X25519MLKEM768 completed when it was the only group. Selection against X25519 was not measured.");
  } else if (host.protocols.tls13 === "yes" && pqc.secp384r1mlkem1024 === "supported") {
    parts.push("SecP384r1MLKEM1024 finished. That is above the recommended X25519MLKEM768 parameter. Keep it. It is not CNSA 2.0 compliance. Add X25519MLKEM768 for browsers.");
  } else if (host.protocols.tls13 === "yes" && pqc.secp256r1mlkem768 === "supported") {
    parts.push("SecP256r1MLKEM768 established. Same ML-KEM-768 size, on P-256. Not above the recommended group. Add X25519MLKEM768 for browsers.");
  } else if (host.protocols.tls13 === "yes" && pqc.x25519mlkem768 === "untested") {
    parts.push("Hybrid was not tested. Rescan.");
  } else if (host.protocols.tls13 === "yes") {
    parts.push("Add X25519MLKEM768.");
  } else if (host.protocols.tls13 === "no") {
    parts.push("Add the hybrid after TLS 1.3 is on.");
  }
  if (
    host.protocols.tls13 === "yes" &&
    pqc.secp384r1mlkem1024 === "supported" &&
    (pqc.x25519mlkem768 === "preferred" || pqc.x25519mlkem768 === "supported" || pqc.x25519mlkem768 === "available")
  ) {
    parts.push("SecP384r1MLKEM1024 also established. ML-KEM-1024 with P-384, above the recommended parameter. Keep it. Not CNSA 2.0 compliance.");
  }
  if (
    host.protocols.tls13 === "yes" &&
    pqc.secp256r1mlkem768 === "supported" &&
    (pqc.x25519mlkem768 === "preferred" || pqc.x25519mlkem768 === "supported" || pqc.x25519mlkem768 === "available")
  ) {
    parts.push("SecP256r1MLKEM768 also established. Same ML-KEM-768 size, on P-256. Not the Recommended group.");
  }

  const cert = host.certificate;
  const certBroken =
    !!cert &&
    ((cert.keyAlgorithm === "RSA" && cert.bits != null && cert.bits < 2048) ||
      sha1(cert.signatureAlgorithm) ||
      (cert.daysRemaining != null && cert.daysRemaining < 0) ||
      cert.selfSigned ||
      cert.nameOk === false);
  if (certBroken) parts.push("Reissue the certificate.");

  const covered =
    host.protocols.tls13 === "yes" &&
    host.protocols.tls12 !== "yes" &&
    pqc.x25519mlkem768 === "preferred" &&
    host.protocols.tls10 !== "yes" &&
    host.protocols.tls11 !== "yes" &&
    host.acceptsRsaKeyTransport !== true &&
    host.acceptsCbc !== true &&
    host.accepts3des !== true &&
    !finiteField &&
    !certBroken;
  const certExpected = "A classical certificate is expected. Public WebPKI authentication is still predominantly classical.";
  if (covered) {
    parts.push(`Hybrid key establishment in place. HNDL mitigated on this path. ${certExpected}`);
  } else if (host.protocols.tls13 === "yes" && pqc.x25519mlkem768 === "preferred") {
    parts.push(`HNDL mitigated for sessions that select X25519MLKEM768. Sessions that still finish on TLS 1.2 or a classical suite are not. ${certExpected}`);
  } else if (host.protocols.tls13 === "yes" && (pqc.secp384r1mlkem1024 === "supported" || pqc.secp256r1mlkem768 === "supported")) {
    parts.push(`HNDL mitigated only for clients that select that hybrid. ${certExpected}`);
  } else if (host.protocols.tls13 === "yes" && pqc.x25519mlkem768 === "supported") {
    parts.push("HNDL is not mitigated until clients finish on X25519MLKEM768.");
  } else if (host.protocols.tls13 === "yes" && pqc.x25519mlkem768 === "available") {
    parts.push("HNDL mitigation for the hybrid-only handshake was observed. Selection against X25519 was not measured.");
  } else if (host.protocols.tls13 === "unknown" || (host.protocols.tls13 === "yes" && pqc.x25519mlkem768 === "untested")) {
    parts.push("HNDL was not measured on this path.");
  } else {
    parts.push("HNDL is not mitigated on this path.");
  }
  if ((host.protocols.tls12 === "yes" || host.protocols.tls11 === "yes" || host.protocols.tls10 === "yes") && host.accepts3des == null) {
    parts.push("3DES was not tested.");
  }
  return parts.join(" ");
}

function serviceFor(host: HostResult): string {
  if (host.refused) return "Not tested";
  if (host.port === 443) return "HTTPS";
  if (host.port === 8443) return "HTTPS (alternate)";
  return `TLS ${host.port}`;
}

function cipherLine(host: HostResult): string {
  if (host.refused) return "Private or special-use address. The hosted collector did not connect.";
  if (!host.reachable) return host.error ?? "No handshake.";
  const parts = [host.negotiatedProtocol, host.negotiatedCipher, host.keyExchange].filter(
    (part): part is string => Boolean(part),
  );
  if (host.protocols.tls10 === "yes") parts.push("TLS 1.0 accepted");
  if (host.protocols.tls11 === "yes") parts.push("TLS 1.1 accepted");
  if (host.accepts3des) parts.push("3DES accepted");
  if (host.acceptsRsaKeyTransport) parts.push("RSA key transport accepted");
  if (host.acceptsCbc) parts.push("CBC accepted");
  if (host.pqc.x25519mlkem768 === "preferred") {
    parts.push(legacyOpen(host) ? "X25519MLKEM768 selected, legacy still accepted" : "X25519MLKEM768 selected");
  } else if (host.pqc.x25519mlkem768 === "supported") {
    parts.push("X25519MLKEM768 supported, not selected");
  } else if (host.pqc.x25519mlkem768 === "available") {
    parts.push("X25519MLKEM768 completed, selection not measured");
  } else if (host.pqc.secp384r1mlkem1024 === "supported") {
    parts.push("SecP384r1MLKEM1024 accepted");
  } else if (host.pqc.secp256r1mlkem768 === "supported") {
    parts.push("SecP256r1MLKEM768 accepted");
  } else if (host.protocols.tls13 === "yes") {
    parts.push("TLS 1.3, no hybrid group accepted");
  }
  if (host.ciphers && host.ciphers.length > 1) parts.push(`${host.ciphers.length} suites accepted from the catalog`);
  if (host.certificate && sha1(host.certificate.signatureAlgorithm)) parts.push("SHA-1 certificate");
  return parts.join(" · ") || "Handshake completed with no cipher detail.";
}

export function assetFromHost(host: HostResult, index: number): BoardAsset {
  const base = {
    id: `${host.host}:${host.port}:${index}`,
    hostname: host.port === 443 ? host.host : `${host.host}:${host.port}`,
    ip: host.ip ?? "—",
    service: serviceFor(host),
    ciphers: cipherLine(host),
    checks: cipherChecks(host),
    commands: host.commands,
    family: "scanned" as const,
  };

  if (host.refused) {
    return {
      ...base,
      risk: "medium",
      recommendation: "Not scored. Run the on-network collector if this address is in scope. Do not brief it as low.",
    };
  }
  if (!host.reachable || !host.certificate) {
    return {
      ...base,
      risk: "high",
      recommendation: "No completed handshake. Rescan before anyone briefs this asset as low.",
    };
  }

  const cert = host.certificate;
  const shortRsa = cert.keyAlgorithm === "RSA" && cert.bits != null && cert.bits < 2048;
  const expired = cert.daysRemaining != null && cert.daysRemaining < 0;
  const brokenIdentity = cert.selfSigned || !cert.nameOk || sha1(cert.signatureAlgorithm);
  const recommendation = recommendationFor(host);

  let risk: BoardRisk = "low";
  if (
    host.protocols.tls10 === "yes" ||
    host.protocols.tls11 === "yes" ||
    host.accepts3des ||
    shortRsa ||
    sha1(cert.signatureAlgorithm) ||
    expired ||
    (host.protocols.tls12 !== "yes" && host.protocols.tls13 !== "yes") ||
    host.acceptsRsaKeyTransport ||
    (host.ciphers ?? []).some((suite) => /^(DHE|DH)-/i.test(suite.name)) ||
    brokenIdentity
  ) {
    risk = "high";
  } else if (host.protocols.tls13 !== "yes" || host.pqc.x25519mlkem768 !== "preferred" || host.acceptsCbc || host.protocols.tls12 === "yes") {
    risk = "medium";
  }

  return { ...base, risk, recommendation };
}

export function assetsFromAssessment(hosts: HostResult[]): BoardAsset[] {
  return hosts.map(assetFromHost);
}

interface Seed {
  service: string;
  risk: BoardRisk;
  prefix: string;
  cipher: (index: number) => string;
  recommendation: (index: number) => string;
}

const SEEDS: Record<string, Seed> = {
  "web-a": {
    service: "HTTPS",
    risk: "low",
    prefix: "cdn",
    cipher: () => "TLS_AES_128_GCM_SHA256 · TLS 1.3 only · X25519MLKEM768 preferred",
    recommendation: () =>
      "Sustain. X25519MLKEM768 is selected. HNDL is mitigated on this path. A classical certificate is expected.",
  },
  "web-g": {
    service: "HTTPS",
    risk: "high",
    prefix: "edge",
    cipher: () =>
      "TLS_AES_128_GCM_SHA256 · X25519MLKEM768 preferred · TLS 1.0, TLS 1.1, CBC, and RSA key transport still accepted",
    recommendation: () =>
      "X25519MLKEM768 is selected. HNDL is mitigated for those sessions. Remove TLS 1.0, TLS 1.1, CBC, and RSA cipher suites. A classical certificate is expected. The hybrid does not cover the older sessions.",
  },
  "web-b": {
    service: "HTTPS",
    risk: "medium",
    prefix: "app",
    cipher: (index) => {
      const suite = index < 16 ? "TLS_AES_128_GCM_SHA256" : "TLS_AES_256_GCM_SHA384";
      const hybrid = index < 4 ? "X25519MLKEM768 supported, X25519 selected" : "hybrid group absent";
      return `${suite} · TLS 1.3 · ${hybrid} · no CBC`;
    },
    recommendation: () =>
      "Prefer X25519MLKEM768. Do not remove it. TLS 1.3 is already on, so this is a configuration change, not a rebuild.",
  },
  "web-c": {
    service: "HTTPS",
    risk: "medium",
    prefix: "www",
    cipher: (index) => {
      const suite =
        index < 18 ? "TLS_AES_128_GCM_SHA256" : index < 25 ? "TLS_AES_256_GCM_SHA384" : "TLS_CHACHA20_POLY1305_SHA256";
      return `${suite} · TLS 1.3 · CBC still offered on TLS 1.2 (ECDHE, not static RSA) · hybrid absent`;
    },
    recommendation: () => "Deprecate and remove the CBC suites, then prefer X25519MLKEM768. A current browser hides the downgrade.",
  },
  "web-d": {
    service: "HTTPS",
    risk: "medium",
    prefix: "erp",
    cipher: (index) => {
      const suite =
        index < 11
          ? "ECDHE-RSA-AES128-GCM-SHA256"
          : index < 16
            ? "ECDHE-ECDSA-AES128-GCM-SHA256"
            : "ECDHE-RSA-AES256-GCM-SHA384";
      return `${suite} · TLS 1.2 only · AEAD · hybrid not possible`;
    },
    recommendation: () => "Enable TLS 1.3 before any hybrid group can exist. AES-GCM on TLS 1.2 is not PQC readiness.",
  },
  "web-e": {
    service: "HTTPS",
    risk: "high",
    prefix: "partner",
    cipher: (index) =>
      index < 9
        ? "ECDHE-RSA-AES128-GCM-SHA256 negotiated · RSA key transport still accepted · TLS 1.2"
        : "AES128-GCM-SHA256 (static RSA) · no ECDHE · TLS 1.2",
    recommendation: () => "Deprecate and remove RSA key transport. Sessions recorded today decrypt later with the server key.",
  },
  "web-f": {
    service: "HTTPS",
    risk: "high",
    prefix: "legacy",
    cipher: (index) =>
      index < 4
        ? "ECDHE-RSA-AES128-SHA · TLS 1.0 accepted · HMAC-SHA1"
        : index < 6
          ? "AES128-SHA · TLS 1.0 · 3DES also offered · static RSA"
          : "DES-CBC3-SHA · TLS 1.0 · RSA-1024 · SHA-1 certificate",
    recommendation: (index) =>
      index < 4
        ? "Deprecate and remove TLS 1.0, TLS 1.1, and CBC-SHA. This host cannot be called PQC-ready."
        : index < 6
          ? "Deprecate and remove TLS 1.0, 3DES, and RSA key transport."
          : "Replace this listener. 3DES is the best suite, and the certificate is RSA-1024 with SHA-1.",
  },
};

function chk(
  enabled: boolean,
  label: string,
  risk: BoardRisk | null = null,
  pqc = false,
  action?: "retire" | "prefer",
): CipherCheck {
  const row: CipherCheck = { enabled, label, risk };
  if (pqc) row.pqc = true;
  if (action) row.action = action;
  else if (enabled && risk && !pqc) row.action = "retire";
  return row;
}

/** Checklist rows match the seed prose. TLS 1.3 AEAD is never marked PQC. */
export function exampleChecks(id: string, index: number): CipherCheck[] {
  switch (id) {
    case "web-a":
      return [
        chk(true, "TLS 1.3"),
        chk(false, "TLS 1.2"),
        chk(false, "TLS 1.1"),
        chk(false, "TLS 1.0"),
        chk(true, "X25519MLKEM768 preferred", null, true),
        chk(false, "CBC"),
        chk(false, "RSA key transport"),
        chk(false, "3DES"),
        chk(true, "TLS 1.3  TLS_AES_128_GCM_SHA256  negotiated"),
      ];
    case "web-g":
      return [
        chk(true, "TLS 1.3"),
        chk(true, "TLS 1.2", "medium"),
        chk(true, "TLS 1.1", "high"),
        chk(true, "TLS 1.0", "high"),
        chk(true, "X25519MLKEM768 preferred", null, true),
        chk(true, "CBC", "medium"),
        chk(true, "RSA key transport", "high"),
        chk(false, "3DES"),
        chk(true, "TLS 1.3  TLS_AES_128_GCM_SHA256  negotiated"),
        chk(true, "TLS 1.2  ECDHE-RSA-AES128-SHA", "medium"),
        chk(true, "TLS 1.0  AES128-SHA", "high"),
      ];
    case "web-b": {
      const suite = index < 16 ? "TLS_AES_128_GCM_SHA256" : "TLS_AES_256_GCM_SHA384";
      return [
        chk(true, "TLS 1.3"),
        chk(true, "TLS 1.2"),
        chk(false, "TLS 1.1"),
        chk(false, "TLS 1.0"),
        index < 4
          ? chk(true, "X25519MLKEM768 supported, clients still finish on a classical group", "medium", false, "prefer")
          : chk(false, "X25519MLKEM768 not accepted", "medium"),
        chk(false, "CBC"),
        chk(false, "RSA key transport"),
        chk(false, "3DES"),
        chk(true, `TLS 1.3  ${suite}  negotiated`),
      ];
    }
    case "web-c": {
      const suite =
        index < 18 ? "TLS_AES_128_GCM_SHA256" : index < 25 ? "TLS_AES_256_GCM_SHA384" : "TLS_CHACHA20_POLY1305_SHA256";
      return [
        chk(true, "TLS 1.3"),
        chk(true, "TLS 1.2"),
        chk(false, "TLS 1.1"),
        chk(false, "TLS 1.0"),
        chk(false, "X25519MLKEM768 not accepted", "medium"),
        chk(true, "CBC", "medium"),
        chk(false, "RSA key transport"),
        chk(false, "3DES"),
        chk(true, `TLS 1.3  ${suite}  negotiated`),
        chk(true, "TLS 1.2  ECDHE-RSA-AES128-SHA", "medium"),
        chk(true, "TLS 1.2  ECDHE-RSA-AES256-SHA", "medium"),
      ];
    }
    case "web-d": {
      const suite =
        index < 11
          ? "ECDHE-RSA-AES128-GCM-SHA256"
          : index < 16
            ? "ECDHE-ECDSA-AES128-GCM-SHA256"
            : "ECDHE-RSA-AES256-GCM-SHA384";
      return [
        chk(false, "TLS 1.3"),
        chk(true, "TLS 1.2"),
        chk(false, "TLS 1.1"),
        chk(false, "TLS 1.0"),
        chk(false, "X25519MLKEM768 not possible until TLS 1.3", "medium"),
        chk(false, "CBC"),
        chk(false, "RSA key transport"),
        chk(false, "3DES"),
        chk(true, `TLS 1.2  ${suite}  negotiated`),
      ];
    }
    case "web-e":
      return [
        chk(false, "TLS 1.3"),
        chk(true, "TLS 1.2"),
        chk(false, "TLS 1.1"),
        chk(false, "TLS 1.0"),
        chk(false, "X25519MLKEM768 not possible until TLS 1.3", "medium"),
        chk(true, "CBC", "medium"),
        chk(true, "RSA key transport", "high"),
        chk(false, "3DES"),
        index < 9
          ? chk(true, "TLS 1.2  ECDHE-RSA-AES128-GCM-SHA256  negotiated")
          : chk(true, "TLS 1.2  AES128-GCM-SHA256  negotiated", "high"),
        chk(true, "TLS 1.2  AES128-SHA", "high"),
      ];
    case "web-f": {
      const rows: CipherCheck[] = [
        chk(false, "TLS 1.3"),
        chk(true, "TLS 1.2"),
        chk(true, "TLS 1.1", "high"),
        chk(true, "TLS 1.0", "high"),
        chk(false, "X25519MLKEM768 not possible until TLS 1.3", "medium"),
        chk(true, "CBC", "medium"),
        chk(index >= 4, "RSA key transport", index >= 4 ? "high" : null),
        chk(index >= 4, "3DES", index >= 4 ? "high" : null),
      ];
      if (index < 4) rows.push(chk(true, "TLS 1.0  ECDHE-RSA-AES128-SHA", "medium"));
      else if (index < 6) {
        rows.push(chk(true, "TLS 1.0  AES128-SHA", "high"));
        rows.push(chk(true, "TLS 1.0  DES-CBC3-SHA", "high"));
      } else rows.push(chk(true, "TLS 1.0  DES-CBC3-SHA  negotiated", "high"));
      return rows;
    }
    default:
      throw new Error(`No example checks for ${id}`);
  }
}

function ipAt(base: [number, number, number], start: number): string {
  const value = start;
  return `${base[0]}.${base[1]}.${base[2] + Math.floor(value / 256)}.${value % 256}`;
}

function expand(
  profiles: { id: string; count: number }[],
  family: BoardFamily,
  base: [number, number, number],
): BoardAsset[] {
  const rows: BoardAsset[] = [];
  let cursor = 10;
  for (const profile of profiles) {
    const seed = SEEDS[profile.id];
    if (!seed) throw new Error(`No board seed for ${profile.id}`);
    for (let index = 0; index < profile.count; index += 1) {
      const n = index + 1;
      rows.push({
        id: `${profile.id}-${n}`,
        hostname: `${seed.prefix}-${String(n).padStart(2, "0")}.harbourline.example`,
        ip: ipAt(base, cursor),
        service: seed.service,
        ciphers: seed.cipher(index),
        checks: exampleChecks(profile.id, index),
        risk: seed.risk,
        recommendation: seed.recommendation(index),
        family,
      });
      cursor += 1;
    }
  }
  return rows;
}

export function fleetBoardAssets(): BoardAsset[] {
  return [...expand(WEB_PROFILES, "web", [203, 0, 113])];
}

function expectCount(got: number, want: number, label: string): void {
  if (got !== want) throw new Error(`${label} is ${got}, expected ${want}`);
}

const fleetCheck = fleetBoardAssets();
const fleetCounts = countRisks(fleetCheck);
expectCount(fleetCheck.length, 100, "fleet rows");
expectCount(fleetCounts.high, 21, "fleet high");
expectCount(fleetCounts.medium, 71, "fleet medium");
expectCount(fleetCounts.low, 8, "fleet low");
if (new Set(fleetCheck.map((row) => row.hostname)).size !== fleetCheck.length) {
  throw new Error("fleet hostnames are not unique");
}
if (new Set(fleetCheck.map((row) => row.ip)).size !== fleetCheck.length) {
  throw new Error("fleet addresses are not unique");
}
