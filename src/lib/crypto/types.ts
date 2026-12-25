export type ShelfLife = "short" | "multi" | "long";

export type Tri = "yes" | "no" | "unknown";

export type PqcSupport = "preferred" | "supported" | "available" | "absent" | "untested";

export type Severity = "critical" | "high" | "moderate" | "low" | "info";

export type GroupSupport = "supported" | "absent" | "untested";

export interface ChainLink {
  subject: string;
  issuer: string;
  signatureAlgorithm: string;
  keyAlgorithm: string;
  bits: number | null;
  curve: string | null;
  notAfter: string | null;
}

export interface CertificateFacts {
  subject: string;
  issuer: string;
  san: string[];
  notBefore: string | null;
  notAfter: string | null;
  daysRemaining: number | null;
  keyAlgorithm: string;
  bits: number | null;
  curve: string | null;
  signatureAlgorithm: string;
  fingerprint256: string;
  selfSigned: boolean;
  trusted: boolean;
  nameOk: boolean;
  nameError: string | null;
  chain: ChainLink[];
}

export interface CipherSuite {
  protocol: string;
  name: string;
  /** negotiated = the suite this collector settled on. weak = accepted, and it fails a current rule. */
  note: "negotiated" | "accepted" | "weak";
}

export interface HostResult {
  input: string;
  host: string;
  port: number;
  ip: string | null;
  reachable: boolean;
  refused: boolean;
  error: string | null;
  protocols: { tls10: Tri; tls11: Tri; tls12: Tri; tls13: Tri };
  negotiatedProtocol: string | null;
  negotiatedCipher: string | null;
  tls12Cipher: string | null;
  keyExchange: string | null;
  alpn: string | null;
  acceptsCbc: boolean | null;
  acceptsRsaKeyTransport: boolean | null;
  accepts3des: boolean | null;
  /** Suites from HNDL's catalog that this listener selected. Absent on a briefing saved before this field existed. */
  ciphers?: CipherSuite[];
  pqc: {
    x25519mlkem768: PqcSupport;
    secp256r1mlkem768: GroupSupport;
    secp384r1mlkem1024: GroupSupport;
    selectedGroup: string | null;
  };
  certificate: CertificateFacts | null;
  /** Calls this collector actually made. Absent on an illustrative row and on a briefing saved before this field existed. */
  commands?: string[];
}

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  detail: string;
  recommendation: string;
  citation: string;
  hosts: string[];
}

export interface Assessment {
  id: string;
  mode: "live" | "illustrative";
  engagement: string;
  preparedFor: string;
  shelfLife: ShelfLife;
  createdAt: string;
  collector: "hosted" | "on-network";
  /** Node.js and OpenSSL of the process that composed this briefing. */
  runtime?: string;
  attestation: string | null;
  standardsNote: string;
  hosts: HostResult[];
  findings: Finding[];
  classicalScore: number | null;
  quantumExposure: number | null;
  classicalGrade: string;
  quantumLabel: string;
  executive: string[];
  actions: { when: string; text: string }[];
  coverage: { requested: number; tested: number; refused: number; unreachable: number };
  /** Earlier live pass this briefing was measured against. Absent on a first pass. */
  priorId?: string | null;
}
