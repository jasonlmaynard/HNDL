import type {
  Assessment,
  Finding,
  HostResult,
  Severity,
  ShelfLife,
} from "./types";

export const STANDARDS_NOTE =
  "Scored against NIST SP 800-52 Rev. 2, SP 800-131A Rev. 2, RFC 8996, FIPS 203/204/205, and NIST IR 8547 as finalized on 27 October 2026. End of 2027 is this program's first-cut target. It lines up with scoped milestones, and it is not a universal deadline for commercial TLS. CNSSP 15, as stated in the CNSA 2.0 FAQ version 2.2 (October 2026), requires CNSA 2.0 in new National Security System acquisitions from 1 January 2027. Canadian departments update Phase 2 plans by 1 April 2027. That is a planning date, not a completed migration. EO 14412 requires NIST to finish its own pilot by 31 December 2027. IR 8547 still deprecates quantum-vulnerable signatures and key establishment after 2030 and disallows them after 2035. On 2 December 2026, ONCD, NSA and CISA urged a faster transition. On 3 December 2026 NIST said a tighter timeline is coming. It has not published one.";

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  moderate: 2,
  low: 3,
  info: 4,
};

function clamp(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}

function grade(score: number): string {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

function quantumLabel(exposure: number): string {
  if (exposure <= 30) return "Hybrid ready";
  if (exposure <= 50) return "Partial";
  if (exposure <= 75) return "Exposed";
  return "Unprepared";
}

function sha1(name: string): boolean {
  return /sha-?1([^0-9]|$)/i.test(name);
}

function isMlDsa(name: string): boolean {
  return /ml-?dsa|dilithium/i.test(name);
}

function hostLabel(h: HostResult): string {
  return h.port === 443 ? h.host : `${h.host}:${h.port}`;
}

function withSuites(h: HostResult, match: (name: string) => boolean): string {
  const hits = (h.ciphers ?? []).filter((suite) => match(suite.name));
  const shown = hits.map((suite) => `${suite.protocol} ${suite.name}`).join(", ");
  return shown ? `${hostLabel(h)} — ${shown}` : hostLabel(h);
}

function tested(hosts: HostResult[]): HostResult[] {
  return hosts.filter((h) => h.reachable && h.certificate);
}

export function classicalForHost(h: HostResult): number {
  let c = 100;
  if (h.protocols.tls10 === "yes") c -= 40;
  if (h.protocols.tls11 === "yes") c -= 22;
  const modern = h.protocols.tls12 === "yes" || h.protocols.tls13 === "yes";
  if (!modern) c -= 30;
  else if (h.protocols.tls13 !== "yes") c -= 14;
  const cert = h.certificate;
  if (cert?.keyAlgorithm === "RSA" && cert.bits != null && cert.bits < 2048) c -= 40;
  else if (cert?.keyAlgorithm === "RSA" && cert.bits != null && cert.bits < 3072) c -= 8;
  if (cert && sha1(cert.signatureAlgorithm)) c -= 35;
  if (cert?.daysRemaining != null && cert.daysRemaining < 0) c -= 30;
  if (cert?.selfSigned) c -= 16;
  if (cert && !cert.nameOk) c -= 16;
  if (h.acceptsRsaKeyTransport) c -= 18;
  if ((h.ciphers ?? []).some((suite) => /^(DHE|DH)-/i.test(suite.name))) c -= 18;
  if (h.accepts3des) c -= 24;
  if (h.acceptsCbc) c -= 8;
  if (cert?.daysRemaining != null && cert.daysRemaining >= 0 && cert.daysRemaining < 30) c -= 6;
  if (cert?.keyAlgorithm === "EC" && cert.bits != null && cert.bits < 224) c -= 30;
  else if (cert?.keyAlgorithm === "EC" && cert.bits != null && cert.bits < 256) c -= 12;
  return clamp(c);
}

export function quantumForHost(h: HostResult, shelf: ShelfLife): number {
  const prefers = h.pqc.x25519mlkem768 === "preferred";
  const supports = h.pqc.x25519mlkem768 === "supported" || h.pqc.x25519mlkem768 === "available" || prefers;
  let q = 78;
  if (h.protocols.tls13 !== "yes") q = 92;
  else if (prefers) q = 28;
  else if (supports) q = 48;
  if (h.certificate && isMlDsa(h.certificate.signatureAlgorithm)) q -= 14;
  if (shelf === "long") q += 8;
  if (shelf === "short") q -= 6;
  if (h.protocols.tls10 === "yes") q += 4;
  return clamp(q);
}

function push(
  map: Map<string, Finding>,
  finding: Finding,
): void {
  const existing = map.get(finding.id);
  if (!existing) {
    map.set(finding.id, finding);
    return;
  }
  for (const host of finding.hosts) {
    if (!existing.hosts.includes(host)) existing.hosts.push(host);
  }
}

export function buildFindings(hosts: HostResult[], shelf: ShelfLife): Finding[] {
  const map = new Map<string, Finding>();
  const live = tested(hosts);

  const names = (pred: (h: HostResult) => boolean) =>
    live.filter(pred).map(hostLabel);

  const tls10 = names((h) => h.protocols.tls10 === "yes");
  if (tls10.length) {
    push(map, {
      id: "protocol-tls10",
      severity: "critical",
      title: "TLS 1.0 is still accepted",
      detail:
        "The server completed a TLS 1.0 handshake. TLS 1.0 lacks modern AEAD cipher suites and has known protocol and CBC-mode weaknesses. RFC 8996 says it MUST NOT be negotiated.",
      recommendation:
        "Disable TLS 1.0. Do not leave it enabled for a single legacy client without a dated exception and a compensating control.",
      citation: "RFC 8996",
      hosts: tls10,
    });
  }

  const tls11 = names((h) => h.protocols.tls11 === "yes");
  if (tls11.length) {
    push(map, {
      id: "protocol-tls11",
      severity: "high",
      title: "TLS 1.1 is still accepted",
      detail:
        "TLS 1.1 is deprecated and prohibited alongside TLS 1.0. It is not a stepping stone to post-quantum key establishment. Hybrid ML-KEM groups exist only in TLS 1.3.",
      recommendation: "Disable TLS 1.1. Prefer TLS 1.3, with TLS 1.2 retained only where a named dependency still requires it.",
      citation: "RFC 8996",
      hosts: tls11,
    });
  }

  const no13 = names((h) => h.protocols.tls13 === "no");
  if (no13.length) {
    push(map, {
      id: "protocol-no-tls13",
      severity: "moderate",
      title: "TLS 1.3 is not offered",
      detail:
        "TLS 1.2 can still be classically acceptable, but it cannot negotiate X25519MLKEM768 or the other hybrid ML-KEM groups. US federal systems are expected to support TLS 1.3 by 2 January 2030, and TLS is called out as an early PQC priority in IR 8547.",
      recommendation:
        "Enable TLS 1.3 with an AEAD cipher before the end of 2027. Treat TLS 1.2 as a compatibility path, not the destination. Hybrid groups exist only in TLS 1.3.",
      citation: "NIST IR 8547 (27 Oct 2026); OMB M-26-15; SP 800-52 Rev. 2",
      hosts: no13,
    });
  }

  const noModern = names((h) => h.protocols.tls12 !== "yes" && h.protocols.tls13 !== "yes");
  if (noModern.length) {
    push(map, {
      id: "protocol-no-modern",
      severity: "critical",
      title: "No TLS 1.2 or TLS 1.3",
      detail: "The service did not complete a TLS 1.2 or TLS 1.3 handshake. There is no acceptable NIST protocol left on this listener.",
      recommendation: "Replace or reconfigure the endpoint before it carries production traffic.",
      citation: "NIST SP 800-52 Rev. 2",
      hosts: noModern,
    });
  }

  const shortRsa = names(
    (h) =>
      h.certificate?.keyAlgorithm === "RSA" &&
      h.certificate.bits != null &&
      h.certificate.bits < 2048,
  );
  if (shortRsa.length) {
    push(map, {
      id: "cert-rsa-short",
      severity: "critical",
      title: "RSA key is below the 2048-bit floor",
      detail:
        "SP 800-131A Rev. 2 disallows RSA moduli shorter than 2048 bits. This is a present-day classical failure, separate from the later quantum deprecation.",
      recommendation: "Reissue on RSA-3072 or, preferably, move the certificate plan toward ML-DSA and keep RSA only as a temporary bridge at 2048 or larger.",
      citation: "NIST SP 800-131A Rev. 2",
      hosts: shortRsa,
    });
  }

  const rsa2048 = names(
    (h) =>
      h.certificate?.keyAlgorithm === "RSA" &&
      h.certificate.bits != null &&
      h.certificate.bits >= 2048 &&
      h.certificate.bits < 3072,
  );
  if (rsa2048.length) {
    push(map, {
      id: "cert-rsa-2048",
      severity: "low",
      title: "RSA-2048 meets the classical floor only",
      detail:
        "2048 bits is the minimum modulus SP 800-131A still accepts. It is not a long-term control. IR 8547 final deprecates RSA after 2030 and disallows it after 2035 at every strength, including 3072 and above. A 2048-bit key does not buy extra time against that schedule, and it is a weaker classical margin than 3072.",
      recommendation:
        "Stop treating RSA-2048 as the target state. For anything that will still be in service past 2027, plan the certificate transition now. Larger RSA is only a bridge.",
      citation: "NIST SP 800-131A Rev. 2; NIST IR 8547 final (27 Oct 2026)",
      hosts: rsa2048,
    });
  }

  const sha1hosts = names((h) => (h.certificate ? sha1(h.certificate.signatureAlgorithm) : false));
  if (sha1hosts.length) {
    push(map, {
      id: "cert-sha1",
      severity: "critical",
      title: "Certificate is signed with SHA-1",
      detail: "SHA-1 signatures are disallowed for authentication. A chain that still uses SHA-1 should be treated as untrusted for new sessions.",
      recommendation: "Reissue the certificate and any intermediate that still uses SHA-1. SHA-256 is the classical minimum; it is not a post-quantum signature.",
      citation: "NIST SP 800-131A Rev. 2; SP 800-52 Rev. 2",
      hosts: sha1hosts,
    });
  }

  const expired = names((h) => (h.certificate?.daysRemaining ?? 1) < 0);
  if (expired.length) {
    push(map, {
      id: "cert-expired",
      severity: "critical",
      title: "Certificate is expired",
      detail: "Clients that validate properly will fail this handshake. Clients that do not are accepting an assertion with no remaining validity.",
      recommendation: "Reissue and deploy a current certificate. Investigate why renewal did not fire.",
      citation: "RFC 5280; operational trust",
      hosts: expired,
    });
  }

  const soon = names((h) => {
    const d = h.certificate?.daysRemaining;
    return d != null && d >= 0 && d < 30;
  });
  if (soon.length) {
    push(map, {
      id: "cert-soon",
      severity: "moderate",
      title: "Certificate expires within 30 days",
      detail: "Validity is still intact, but the renewal window is inside a month. Expired certificates become an availability incident, then a temptation to disable validation.",
      recommendation: "Renew now and confirm the replacement is actually served, not just issued.",
      citation: "Operational practice",
      hosts: soon,
    });
  }

  const selfSigned = names((h) => h.certificate?.selfSigned === true);
  if (selfSigned.length) {
    push(map, {
      id: "cert-self-signed",
      severity: "high",
      title: "Certificate is self-signed",
      detail:
        "A self-signed certificate does not chain to a trust anchor the collector recognizes. That can be intentional on a private PKI the collector does not have. On a public listener it means clients are asked to trust an unauthenticated key.",
      recommendation:
        "On public names, serve a publicly trusted chain. On private PKI, distribute the issuing CA explicitly and do not disable validation.",
      citation: "RFC 5280",
      hosts: selfSigned,
    });
  }

  const untrusted = names(
    (h) =>
      h.certificate != null &&
      !h.certificate.trusted &&
      !h.certificate.selfSigned &&
      h.certificate.nameOk &&
      (h.certificate.daysRemaining ?? 0) >= 0,
  );
  if (untrusted.length) {
    push(map, {
      id: "cert-untrusted",
      severity: "high",
      title: "Certificate chain is not trusted by this collector",
      detail:
        "The handshake completed, the name matched, and the certificate is not expired, but the chain does not end at a trust anchor in this collector's store. That is expected for a private PKI. On a public name it means clients have no reason to believe the key.",
      recommendation:
        "Serve a chain that validates to a public trust anchor, or distribute the private issuing CA on purpose. Do not fix this by turning validation off.",
      citation: "RFC 5280",
      hosts: untrusted,
    });
  }

  const nameMismatch = names((h) => h.certificate != null && !h.certificate.nameOk);
  if (nameMismatch.length) {
    push(map, {
      id: "cert-name",
      severity: "high",
      title: "Certificate name does not match the target",
      detail:
        "The presented certificate is not valid for the name or address that was requested. Users or devices that ignore the mismatch are not authenticating the endpoint.",
      recommendation: "Serve a certificate whose SAN includes every name and address clients actually use.",
      citation: "RFC 6125; RFC 5280",
      hosts: nameMismatch,
    });
  }

  const rsaKex = live.filter((h) => h.acceptsRsaKeyTransport === true).map((h) => withSuites(h, (name) => /^AES/.test(name) && !/ECDHE|DHE/.test(name)));
  if (rsaKex.length) {
    push(map, {
      id: "kex-rsa",
      severity: "high",
      title: "Static RSA key transport is still selected",
      detail:
        "The static-RSA probe offers only RSA key-transport suites, from TLS 1.0 through TLS 1.2. The row names the protocol and suite the server selected. RFC 10015 says a TLS 1.2 server MUST NOT select those suites. A selection on TLS 1.0 or TLS 1.1 is also unacceptable, because RFC 8996 prohibits those protocols. This is not an ECDHE_RSA finding. ECDHE_RSA uses the RSA certificate for authentication and ephemeral ECDH for the session secret.",
      recommendation:
        "Remove TLS 1.2 static-RSA key-transport suites. Retain suitable ECDHE_RSA suites where RSA certificate authentication is still required. Move the listener to TLS 1.3 and select X25519MLKEM768.",
      citation: "RFC 10015; RFC 8996",
      hosts: rsaKex,
    });
  }

  const finiteField = live
    .filter((h) => (h.ciphers ?? []).some((suite) => /^(DHE|DH)-/i.test(suite.name)))
    .map((h) => withSuites(h, (name) => /^(DHE|DH)-/i.test(name)));
  if (finiteField.length) {
    push(map, {
      id: "kex-ffdhe",
      severity: "high",
      title: "Finite-field Diffie-Hellman is still selected",
      detail:
        "The row names the protocol and suite. The catalog offers DHE-RSA-AES128-GCM-SHA256 (0x009E) and DHE-RSA-AES256-GCM-SHA384 (0x009F) at the highest pre-TLS-1.3 version that completed. RFC 10015 prohibits those TLS 1.2 cipher suites. A selection on TLS 1.0 or TLS 1.1 is also unacceptable under RFC 8996. Ephemeral finite-field DHE does provide forward secrecy. The problem is the algorithm family, not a missing forward-secret exchange. Other FFDHE suites, and TLS 1.3 FFDHE groups, are not in this catalog.",
      recommendation: "Remove the named TLS 1.2 finite-field DHE suites. Keep ECDHE, or move the listener to TLS 1.3 and select X25519MLKEM768.",
      citation: "RFC 10015; RFC 8996",
      hosts: finiteField,
    });
  }

  const des3 = names((h) => h.accepts3des === true);
  if (des3.length) {
    push(map, {
      id: "cipher-3des",
      severity: "high",
      title: "3DES is still accepted",
      detail: "Triple-DES is disallowed. The 64-bit block is vulnerable to SWEET32 and it is far below the AES baseline.",
      recommendation: "Remove 3DES and any EXPORT or NULL suites. Keep AES-GCM or ChaCha20-Poly1305.",
      citation: "NIST SP 800-131A Rev. 2; SP 800-52 Rev. 2",
      hosts: des3,
    });
  }

  const cbc = names((h) => h.acceptsCbc === true);
  if (cbc.length) {
    push(map, {
      id: "cipher-cbc",
      severity: "moderate",
      title: "Legacy CBC suites are still accepted",
      detail:
        "CBC-mode TLS cipher suites have been associated with attacks including BEAST, Lucky 13, and padding-oracle variants. The exposure depends on the protocol version, the implementation, and the mitigations. SP 800-52 Rev. 2 does not ban every CBC suite. Prefer AEAD. Remove CBC where no named client still needs it.",
      recommendation: "Prefer AEAD. If a named integration still needs CBC, constrain it and date the exception. Do not treat this as a universal prohibition.",
      citation: "NIST SP 800-52 Rev. 2",
      hosts: cbc,
    });
  }

  const pqcReady = names((h) => h.pqc.x25519mlkem768 === "preferred" || h.pqc.x25519mlkem768 === "supported" || h.pqc.x25519mlkem768 === "available");
  if (pqcReady.length) {
    push(map, {
      id: "pqc-hybrid-present",
      severity: "info",
      title: "X25519MLKEM768 is offered",
      detail:
        "Hybrid selected means the server finished on X25519MLKEM768 after a ClientHello that sent an X25519 key share and also advertised the hybrid. That is hybrid key establishment, the Harvest Now, Decrypt Later outcome available today. Hybrid supported means the hybrid-only handshake finished and a classical share was still accepted. A classical certificate is expected. Certificates are not post-quantum today, and that does not undo the sessions that selected the hybrid.",
      recommendation:
        "Keep X25519MLKEM768 selected. Do not remove it. If it is only supported, make the server select it. Sessions that still finish on TLS 1.2 or a classical group are not covered.",
      citation: "FIPS 203; NIST IR 8547; hybrid group X25519MLKEM768 (0x11EC)",
      hosts: pqcReady,
    });
  }

  const pqcAbsent = names(
    (h) =>
      h.protocols.tls13 === "yes" &&
      h.pqc.x25519mlkem768 === "absent" &&
      h.pqc.secp256r1mlkem768 !== "supported" &&
      h.pqc.secp384r1mlkem1024 !== "supported",
  );
  if (pqcAbsent.length) {
    const severity: Severity = shelf === "short" ? "moderate" : shelf === "long" ? "critical" : "high";
    push(map, {
      id: "pqc-absent",
      severity,
      title: "TLS 1.3 is up, hybrid ML-KEM is not",
      detail:
        shelf === "long"
          ? "TLS 1.3 completed, and the three hybrid handshakes did not finish on their groups. You marked this data as needing confidentiality past 2035. NIST IR 8547 deprecates quantum-vulnerable signatures (RSA, ECDSA, EdDSA) and key establishment (RSA, finite-field DH and MQV, elliptic-curve DH and MQV) after 2030 and disallows them after 2035. A larger key does not leave that transition. P-256 is in those tables. X25519 is quantum-vulnerable ECDH, and IR 8547 does not name it."
          : shelf === "short"
            ? "TLS 1.3 completed, and none of the three hybrid handshakes finished on their group. With a confidentiality lifetime under a year, this is a roadmap gap rather than an emergency. It is still the control to start. The December 2026 statements asked operators to move sooner. They did not publish a new disallow date."
            : "TLS 1.3 completed. The hybrid handshakes did not finish on X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024. NIST IR 8547 deprecates quantum-vulnerable signatures (RSA, ECDSA, EdDSA) and key establishment (RSA, finite-field DH and MQV, elliptic-curve DH and MQV) after 2030 and disallows them after 2035. A larger key does not leave that transition. P-256 is in those tables. X25519 is quantum-vulnerable ECDH, and IR 8547 does not name it. The default shelf life here is multi-year.",
      recommendation:
        "Select X25519MLKEM768 for general TLS clients. Do not treat SecP384r1MLKEM1024 as CNSA 2.0 compliance. This collector does not test standalone ML-KEM-1024 (0x0202).",
      citation: "NIST IR 8547 final (27 Oct 2026); FIPS 203; CNSA 2.0",
      hosts: pqcAbsent,
    });
  }

  const kem1024 = names(
    (h) => h.pqc.secp384r1mlkem1024 === "supported" && h.pqc.x25519mlkem768 === "absent",
  );
  if (kem1024.length) {
    push(map, {
      id: "pqc-mlkem1024",
      severity: "info",
      title: "ML-KEM-1024 hybrid accepted",
      detail:
        "SecP384r1MLKEM1024 (0x11ED) completed a TLS 1.3 handshake on this path. That is P-384 plus ML-KEM-1024. It is above the recommended X25519MLKEM768 parameter. It is not CNSA 2.0 compliance, and this collector does not test standalone ML-KEM-1024 (0x0202). X25519MLKEM768 did not complete.",
      recommendation:
        "On this path, SecP384r1MLKEM1024 finished. That is hybrid key establishment, not a post-quantum system. Do not remove it. Add X25519MLKEM768 if browser clients must get a hybrid. Do not remove TLS 1.2 until a client inventory says it is safe.",
      citation: "FIPS 203; CNSA 2.0; NIST IR 8547",
      hosts: kem1024,
    });
  }

  const noTls13Pqc = names((h) => h.protocols.tls13 === "no");
  if (noTls13Pqc.length) {
    push(map, {
      id: "pqc-needs-tls13",
      severity: shelf === "short" ? "moderate" : "high",
      title: "Post-quantum key establishment cannot be negotiated here",
      detail:
        "X25519MLKEM768 is a TLS 1.3 named group. A listener that does not offer TLS 1.3 cannot be 'ready' for it, regardless of RSA key size. RSA-2048, RSA-4096 and P-384 are all quantum-vulnerable public-key algorithms under the final IR 8547 schedule.",
      recommendation: "Turn on TLS 1.3 first, then prefer the hybrid group. Key size alone will not clear this finding.",
      citation: "NIST IR 8547; hybrid group X25519MLKEM768 (0x11EC)",
      hosts: noTls13Pqc,
    });
  }

  const cnsaGap = names(
    (h) =>
      (h.pqc.x25519mlkem768 === "preferred" || h.pqc.x25519mlkem768 === "supported" || h.pqc.x25519mlkem768 === "available") &&
      h.pqc.secp384r1mlkem1024 === "absent",
  );
  if (cnsaGap.length) {
    push(map, {
      id: "pqc-cnsa-gap",
      severity: "info",
      title: "CNSA 2.0 TLS key establishment was not tested",
      detail:
        "CNSA 2.0 specifies ML-KEM-1024. The current CNSA TLS 1.3 profile draft specifies standalone ML-KEM-1024 (0x0202). This collector tests the RFC 10024 hybrid SecP384r1MLKEM1024 (0x11ED). A finished 0x11ED handshake is not proof of CNSA 2.0 compliance. The October 2026 FAQ says only a hybrid NSA has specifically identified is CNSA 2.0 compliant. X25519MLKEM768 does not meet the ML-KEM-1024 parameter. Ignore this row if the system is not a National Security System.",
      recommendation:
        "For an NSS, implement the applicable NSA-approved TLS profile. Do not infer compliance from SecP384r1MLKEM1024. For other TLS, keep X25519MLKEM768 selected.",
      citation: "CNSA 2.0 FAQ version 2.2 (October 2026); draft-becker-cnsa2-tls-profile",
      hosts: cnsaGap,
    });
  }

  const classicalSig = names(
    (h) => h.certificate != null && !isMlDsa(h.certificate.signatureAlgorithm),
  );
  if (classicalSig.length) {
    push(map, {
      id: "pqc-signature-lag",
      severity: "info",
      title: "Certificate signatures are still classical",
      detail:
        "Key establishment and signatures migrate on different clocks. IR 8547 and the federal memos put PQC key establishment first (high-value systems by the end of 2030) and PQC signatures later (end of 2031 for those systems). A server can prefer X25519MLKEM768 and still present an RSA or ECDSA certificate. That is the current state of the public web, not a scanner bug. Authenticity of the long-lived signature is a separate workstream: ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
      recommendation:
        "Inventory certificate lifetimes that extend past 2031. Do not block hybrid key establishment on the signature migration, and do not claim 'PQC complete' while the chain is still RSA or ECDSA.",
      citation: "FIPS 204; FIPS 205; NIST IR 8547; OMB M-26-15",
      hosts: classicalSig,
    });
  }

  const unreachable = hosts.filter((h) => !h.reachable && !h.refused);
  if (unreachable.length) {
    push(map, {
      id: "coverage-unreachable",
      severity: "moderate",
      title: "Some targets did not complete a handshake",
      detail:
        "No cryptographic opinion is possible for a target this collector could not reach. Unreachable is a coverage gap, not a pass. Causes include filtering, a closed port, anycast that does not answer this network, or a name that does not resolve.",
      recommendation: "Confirm the scope, then repeat the test from a network that is allowed to see the listener. Do not drop these assets from the inventory.",
      citation: "Assessment coverage",
      hosts: unreachable.map(hostLabel),
    });
  }

  const refused = hosts.filter((h) => h.refused);
  if (refused.length) {
    push(map, {
      id: "coverage-refused",
      severity: "info",
      title: "Private or special-use addresses were refused",
      detail:
        "The hosted collector will not open connections to loopback, link-local, cloud-metadata, or RFC1918 addresses. That is deliberate. A hosted scanner that will happily walk your subnet is also a scanner that can be aimed at someone else's internal network.",
      recommendation:
        "Run the on-network container of this same console inside the environment you are authorized to test, and keep the authorization on file. The checks do not change.",
      citation: "Collector scope control",
      hosts: refused.map(hostLabel),
    });
  }

  return [...map.values()].sort((a, b) => {
    const d = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (d !== 0) return d;
    return a.title.localeCompare(b.title);
  });
}

function shelfPhrase(shelf: ShelfLife): string {
  if (shelf === "short") return "confidentiality under twelve months";
  if (shelf === "long") return "confidentiality that must hold past 2035";
  return "multi-year confidentiality that may cross 2030";
}

export function composeAssessment(input: {
  id: string;
  mode: Assessment["mode"];
  engagement: string;
  preparedFor: string;
  shelfLife: ShelfLife;
  createdAt: string;
  collector: Assessment["collector"];
  attestation: string | null;
  hosts: HostResult[];
}): Assessment {
  const findings = buildFindings(input.hosts, input.shelfLife);
  const live = tested(input.hosts);
  const classicalScore = live.length ? Math.min(...live.map(classicalForHost)) : null;
  const quantumExposure = live.length
    ? Math.max(...live.map((h) => quantumForHost(h, input.shelfLife)))
    : null;

  const worst = findings.find((f) => f.severity === "critical" || f.severity === "high");
  const pqcGap = findings.find((f) => f.id === "pqc-absent" || f.id === "pqc-needs-tls13");
  const pqcReady = findings.find((f) => f.id === "pqc-hybrid-present");
  const tlsLegacy = findings.find((f) => f.id === "protocol-tls10" || f.id === "protocol-tls11");

  const executive: string[] = [];
  if (!live.length) {
    executive.push(
      `${input.engagement} produced no completed handshakes. There is nothing to score. Coverage gaps are listed below and are not a clean result.`,
    );
  } else {
    executive.push(
      `${input.engagement} covered ${live.length} responding listener${live.length === 1 ? "" : "s"} on ${new Date(input.createdAt).toUTCString()}, from the ${input.collector === "hosted" ? "hosted" : "on-network"} collector. The shelf-life assumption on this briefing is ${shelfPhrase(input.shelfLife)}.`,
    );
    executive.push(
      classicalScore != null && classicalScore >= 80
        ? `Classical posture on the weakest responding host is ${grade(classicalScore)} (${classicalScore}/100). That score is about today's NIST floor: protocol version, key size, signature hash, forward secrecy and certificate hygiene. It is not a statement about quantum resistance.`
        : `The weakest responding host receives an HNDL classical-posture score of ${grade(classicalScore ?? 0)} (${classicalScore ?? 0}/100) under this tool's rubric. It is not a NIST rating. TLS 1.0 deducts 40. TLS 1.1 deducts 22. No TLS 1.3 deducts 14. Static-RSA key transport deducts 18. A selected finite-field DHE suite deducts 18. CBC deducts 8. RSA under 3072 bits deducts 8. The score floors at 0, so one prohibited protocol plus other deductions can read F (0/100). Ephemeral DHE still provides forward secrecy. RFC 10015 prohibits the TLS 1.2 finite-field suites anyway.`,
    );
    if (tlsLegacy) {
      executive.push(
        "TLS 1.0 or TLS 1.1 still completes. RFC 8996 says both MUST NOT be negotiated. Close that before the post-quantum conversation. SP 800-52 Rev. 2 is narrower: it is not a blanket ban on every public-facing server.",
      );
    }
    if (pqcReady && !pqcGap) {
      executive.push(
        "Where the hybrid group was tested, servers selected X25519MLKEM768. That is the concrete control behind the current noise: ML-KEM-768 (FIPS 203) beside X25519, so a recorded session is not solely protected by a quantum-vulnerable exchange. Certificate signatures on these hosts are still classical. Do not brief this as a finished PQC migration.",
      );
    } else if (pqcGap) {
      executive.push(
        "Post-quantum key establishment is the open item. NIST IR 8547 deprecates quantum-vulnerable signatures (RSA, ECDSA, EdDSA) and key-establishment schemes (RSA, finite-field DH and MQV, elliptic-curve DH and MQV) after 2030 and disallows them after 2035. A larger key does not leave that transition. P-256 is in the tables. X25519 is quantum-vulnerable ECDH, and the report does not name it. End of 2027 is this program's first cut. It is not a universal commercial deadline. New NSS acquisitions are CNSA 2.0 from 1 January 2027. Canadian Phase 2 plans are due 1 April 2027, which is a plan, not a finished migration. NIST's own pilot closes 31 December 2027. On 3 December 2026 NIST said a tighter timeline is coming. It has not published one.",
      );
    }
    if (worst && worst.severity === "critical") {
      executive.push(`The item that should lead the conversation: ${worst.title.toLowerCase()}.`);
    }
    executive.push(
      "This is a point-in-time observation of handshakes, not a certification and not a full cipher sweep. Limits and the attestation are at the end of the briefing.",
    );
  }

  const actions: { when: string; text: string }[] = [];
  const certDefect = findings.some((f) => f.id === "cert-rsa-short" || f.id === "cert-sha1" || f.id === "cert-expired");
  if (tlsLegacy || findings.some((f) => f.id === "cipher-3des" || f.id === "kex-rsa")) {
    actions.push({
      when: "This month",
      text: "Disable TLS 1.0 and TLS 1.1 where a handshake completed. Remove 3DES only if a probe accepted it. Remove static-RSA key-transport suites where that probe selected one. Do not remove ECDHE_RSA.",
    });
  }
  if (certDefect) {
    actions.push({
      when: "This month",
      text: "Reissue the certificates named in the findings for an RSA key under 2048 bits, a SHA-1 signature, or a date that has already passed. Do not reissue RSA-2048 merely because it is RSA-2048.",
    });
  }
  actions.push({
    when: "By the end of 2027",
    text: "Select X25519MLKEM768 on internet-facing TLS 1.3, and remove CBC only where no named client still needs it. Do not remove a hybrid that already finished. End of 2027 is this program's first cut, not a universal commercial deadline. New NSS acquisitions from 1 January 2027 need CNSA 2.0. X25519MLKEM768 does not meet the ML-KEM-1024 parameter, and SecP384r1MLKEM1024 is not that proof. Canadian departments update Phase 2 plans by 1 April 2027.",
  });
  actions.push({
    when: "2030 and 2035, as published",
    text: "IR 8547 still deprecates classical key establishment after 2030 and disallows it after 2035. U.S. federal high-value systems are on post-quantum key establishment by 31 December 2030 and signatures by 31 December 2031 (EO 14412). Keep RSA-2048 only as a temporary classical floor. Start ML-DSA so the certificate is not the leftover. Re-read IR 8547 if NIST publishes the tighter timeline it flagged on 3 December 2026.",
  });
  if (findings.some((f) => f.id === "pqc-cnsa-gap")) {
    actions.push({
      when: "If this is an NSS",
      text: "CNSA 2.0 TLS key establishment was not tested. The profile draft specifies standalone ML-KEM-1024 (0x0202). This collector tested the RFC 10024 hybrid, not that group. Do not infer compliance from SecP384r1MLKEM1024. X25519MLKEM768 does not meet the ML-KEM-1024 parameter.",
    });
  }

  return {
    ...input,
    standardsNote: STANDARDS_NOTE,
    findings,
    classicalScore,
    quantumExposure,
    classicalGrade: classicalScore == null ? "—" : grade(classicalScore),
    quantumLabel: quantumExposure == null ? "No data" : quantumLabel(quantumExposure),
    runtime:
      typeof process !== "undefined" && process.versions?.node && process.versions.openssl
        ? `Node.js ${process.versions.node}, OpenSSL ${process.versions.openssl}`
        : undefined,
    executive,
    actions,
    coverage: {
      requested: input.hosts.length,
      tested: live.length,
      refused: input.hosts.filter((h) => h.refused).length,
      unreachable: input.hosts.filter((h) => !h.reachable && !h.refused).length,
    },
  };
}
