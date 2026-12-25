import { connect as tlsConnect, type TLSSocket } from "node:tls";
import { connect as netConnect, isIP } from "node:net";
import { randomBytes } from "node:crypto";
import { readCertificate } from "./cert";
import type { CertificateFacts, CipherSuite, GroupSupport, PqcSupport, Tri } from "./types";

const HRR_RANDOM = Buffer.from(
  "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C",
  "hex",
);

const GROUP_NAMES: Record<number, string> = {
  0x0017: "secp256r1",
  0x0018: "secp384r1",
  0x0019: "secp521r1",
  0x001d: "X25519",
  0x001e: "X448",
  0x0100: "ffdhe2048",
  0x11eb: "SecP256r1MLKEM768",
  0x11ec: "X25519MLKEM768",
  0x11ed: "SecP384r1MLKEM1024",
};

export function groupName(id: number | null): string | null {
  if (id == null) return null;
  return GROUP_NAMES[id] ?? `0x${id.toString(16)}`;
}

function u8(n: number): Buffer {
  return Buffer.from([n]);
}
function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}
function u24(n: number): Buffer {
  const b = Buffer.alloc(3);
  b.writeUIntBE(n, 0, 3);
  return b;
}
function ext(type: number, data: Buffer): Buffer {
  return Buffer.concat([u16(type), u16(data.length), data]);
}

function clientHello(
  host: string,
  groups: number[],
  shares: { group: number; key: Buffer }[],
  cipherIds?: number[],
): Buffer {
  const random = randomBytes(32);
  const sessionId = randomBytes(32);
  const ids = cipherIds ?? [0x1301, 0x1302, 0x1303, 0xc02c, 0xc030, 0xc02b, 0xc02f, 0xcca9, 0xcca8];
  const ciphers = Buffer.concat(ids.map(u16));
  const sniHost = Buffer.from(host, "utf8");
  const sni = isIP(host)
    ? null
    : Buffer.concat([u16(sniHost.length + 3), u8(0), u16(sniHost.length), sniHost]);
  const groupBytes = Buffer.concat(groups.map(u16));
  const sigs = Buffer.concat([0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807].map(u16));
  const versions = Buffer.concat([0x0304, 0x0303].map(u16));
  const shareBytes = Buffer.concat(shares.map((s) => Buffer.concat([u16(s.group), u16(s.key.length), s.key])));
  const extensions = Buffer.concat([
    ...(sni ? [ext(0x0000, sni)] : []),
    ext(0x000a, Buffer.concat([u16(groupBytes.length), groupBytes])),
    ext(0x000d, Buffer.concat([u16(sigs.length), sigs])),
    ext(0x002b, Buffer.concat([u8(versions.length), versions])),
    ext(0x0033, Buffer.concat([u16(shareBytes.length), shareBytes])),
    ext(0x002d, Buffer.from([0x01, 0x01])),
  ]);
  const body = Buffer.concat([
    u16(0x0303),
    random,
    u8(sessionId.length),
    sessionId,
    u16(ciphers.length),
    ciphers,
    u8(1),
    u8(0),
    u16(extensions.length),
    extensions,
  ]);
  const handshake = Buffer.concat([u8(1), u24(body.length), body]);
  return Buffer.concat([u8(0x16), u16(0x0301), u16(handshake.length), handshake]);
}

interface HelloResult {
  alert: number | null;
  hrr: boolean;
  group: number | null;
  version: number | null;
  cipher: number | null;
}

function parseServer(buf: Buffer): HelloResult | null {
  if (buf.length < 5) return null;
  const type = buf[0];
  const len = buf.readUInt16BE(3);
  if (buf.length < 5 + len) return null;
  const rec = buf.subarray(5, 5 + len);
  if (type === 0x15) return { alert: rec.length > 1 ? rec[1] : 0, hrr: false, group: null, version: null, cipher: null };
  if (type !== 0x16 || rec.length < 4 || rec[0] !== 2) {
    return { alert: null, hrr: false, group: null, version: null, cipher: null };
  }
  const body = rec.subarray(4);
  if (body.length < 39) return null;
  let p = 2;
  const random = body.subarray(p, p + 32);
  p += 32;
  const sidLen = body[p];
  p += 1 + sidLen;
  if (p + 3 > body.length) return null;
  const cipher = body.readUInt16BE(p);
  p += 2;
  p += 1;
  let group: number | null = null;
  let version: number | null = null;
  if (p + 2 <= body.length) {
    const extLen = body.readUInt16BE(p);
    p += 2;
    const end = Math.min(body.length, p + extLen);
    while (p + 4 <= end) {
      const et = body.readUInt16BE(p);
      p += 2;
      const elen = body.readUInt16BE(p);
      p += 2;
      const data = body.subarray(p, p + elen);
      p += elen;
      if (et === 0x002b && data.length >= 2) version = data.readUInt16BE(0);
      if (et === 0x0033 && data.length >= 2) group = data.readUInt16BE(0);
    }
  }
  return { alert: null, hrr: random.equals(HRR_RANDOM), group, version, cipher };
}

function rawHello(
  ip: string,
  port: number,
  host: string,
  groups: number[],
  shares: { group: number; key: Buffer }[],
  cipherIds?: number[],
): Promise<HelloResult | { error: string }> {
  return new Promise((resolve) => {
    const socket = netConnect({ host: ip, port, timeout: 5000 });
    const finish = (value: HelloResult | { error: string }) => {
      socket.destroy();
      resolve(value);
    };
    const timer = setTimeout(() => finish({ error: "timeout" }), 5000);
    let buf = Buffer.alloc(0);
    socket.on("connect", () => socket.write(clientHello(host, groups, shares, cipherIds)));
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const parsed = parseServer(buf);
      if (parsed) {
        clearTimeout(timer);
        finish(parsed);
      }
    });
    socket.on("timeout", () => {
      clearTimeout(timer);
      finish({ error: "timeout" });
    });
    socket.on("error", (error: Error) => {
      clearTimeout(timer);
      finish({ error: error.message });
    });
  });
}

export interface TlsHandshake {
  ok: boolean;
  error: string | null;
  protocol: string | null;
  cipher: string | null;
  ephemeral: string | null;
  alpn: string | null;
  authorized: boolean;
  certificate: CertificateFacts | null;
}

function handshake(options: {
  ip: string;
  port: number;
  servername: string;
  minVersion: string;
  maxVersion: string;
  ciphers?: string;
  ecdhCurve?: string;
  identityHost: string;
}): Promise<TlsHandshake> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (value: TlsHandshake) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const fail = (error: unknown): TlsHandshake => ({
      ok: false,
      error: error instanceof Error ? error.message : "handshake failed",
      protocol: null,
      cipher: null,
      ephemeral: null,
      alpn: null,
      authorized: false,
      certificate: null,
    });
    let socket: TLSSocket;
    try {
      socket = tlsConnect(
        {
          host: options.ip,
          port: options.port,
          servername: options.servername,
          minVersion: options.minVersion as "TLSv1",
          maxVersion: options.maxVersion as "TLSv1.3",
          ...(options.ciphers ? { ciphers: options.ciphers } : {}),
          ...(options.ecdhCurve ? { ecdhCurve: options.ecdhCurve } : {}),
          rejectUnauthorized: false,
          ALPNProtocols: ["h2", "http/1.1"],
        },
        () => {
          const peer = socket.getPeerCertificate(true);
          const eph = socket.getEphemeralKeyInfo();
          let ephemeral: string | null = null;
          if (eph && typeof eph === "object" && "name" in eph && eph.name) ephemeral = String(eph.name);
          else if (eph && typeof eph === "object" && "type" in eph) ephemeral = String(eph.type);
          const cert =
            peer && "raw" in peer && peer.raw
              ? readCertificate(peer, options.identityHost, socket.authorized)
              : null;
          socket.end();
          done({
            ok: true,
            error: null,
            protocol: socket.getProtocol(),
            cipher: socket.getCipher()?.name ?? null,
            ephemeral,
            alpn: socket.alpnProtocol || null,
            authorized: socket.authorized,
            certificate: cert,
          });
        },
      );
    } catch (error) {
      done(fail(error));
      return;
    }
    socket.setTimeout(6000, () => {
      socket.destroy();
      done({ ok: false, error: "timeout", protocol: null, cipher: null, ephemeral: null, alpn: null, authorized: false, certificate: null });
    });
    socket.on("error", (error) => {
      done({
        ok: false,
        error: error.message,
        protocol: null,
        cipher: null,
        ephemeral: null,
        alpn: null,
        authorized: false,
        certificate: null,
      });
    });
  });
}

function suiteAnswer(result: TlsHandshake): boolean | null {
  if (result.ok) return true;
  return null;
}

function versionTri(result: TlsHandshake): Tri {
  if (result.ok) return "yes";
  if (!result.error) return "unknown";
  if (/timeout|ECONNREFUSED|ENETUNREACH|EHOSTUNREACH|ECONNRESET/i.test(result.error)) return "unknown";
  if (/protocol version|unsupported protocol/i.test(result.error)) return "no";
  return "unknown";
}

/** Full TLS 1.3 handshake. Node's OpenSSL 3.5 sends the real hybrid key share and finishes ML-KEM. A blank ephemeral name means the hybrid group was selected. A named curve means a classical group was. */
async function finishedGroup(
  base: { ip: string; port: number; servername: string; identityHost: string },
  curves: string,
): Promise<"completed" | "classical" | "absent" | "untested"> {
  let result: TlsHandshake;
  try {
    result = await handshake({ ...base, minVersion: "TLSv1.3", maxVersion: "TLSv1.3", ecdhCurve: curves });
  } catch {
    return "untested";
  }
  if (!result.ok) {
    if (!result.error || /timeout|ECONNREFUSED|ENETUNREACH|EHOSTUNREACH|ECONNRESET/i.test(result.error)) return "untested";
    return "absent";
  }
  return result.ephemeral ? "classical" : "completed";
}

export interface ProbeOutput {
  reachable: boolean;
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
  ciphers: CipherSuite[];
  pqc: {
    x25519mlkem768: PqcSupport;
    secp256r1mlkem768: GroupSupport;
    secp384r1mlkem1024: GroupSupport;
    selectedGroup: string | null;
  };
  certificate: CertificateFacts | null;
}

const TLS13_SUITES: { id: number; name: string }[] = [
  { id: 0x1301, name: "TLS_AES_128_GCM_SHA256" },
  { id: 0x1302, name: "TLS_AES_256_GCM_SHA384" },
  { id: 0x1303, name: "TLS_CHACHA20_POLY1305_SHA256" },
  { id: 0x1304, name: "TLS_AES_128_CCM_SHA256" },
];

const TLS12_SUITES = [
  "ECDHE-ECDSA-AES128-GCM-SHA256",
  "ECDHE-RSA-AES128-GCM-SHA256",
  "ECDHE-ECDSA-AES256-GCM-SHA384",
  "ECDHE-RSA-AES256-GCM-SHA384",
  "ECDHE-ECDSA-CHACHA20-POLY1305",
  "ECDHE-RSA-CHACHA20-POLY1305",
  "DHE-RSA-AES128-GCM-SHA256",
  "DHE-RSA-AES256-GCM-SHA384",
  "ECDHE-ECDSA-AES128-SHA256",
  "ECDHE-RSA-AES128-SHA256",
  "ECDHE-ECDSA-AES256-SHA384",
  "ECDHE-RSA-AES256-SHA384",
  "ECDHE-ECDSA-AES128-SHA",
  "ECDHE-RSA-AES128-SHA",
  "ECDHE-ECDSA-AES256-SHA",
  "ECDHE-RSA-AES256-SHA",
  "AES128-GCM-SHA256",
  "AES256-GCM-SHA384",
  "AES128-SHA",
  "AES256-SHA",
];

function suiteNote(name: string): "accepted" | "weak" {
  if (/DES|3DES|CBC/i.test(name)) return "weak";
  if (/SHA$|SHA256$|SHA384$/.test(name) && !/GCM|CHACHA|POLY1305/i.test(name)) return "weak";
  if (/^AES/.test(name)) return "weak";
  return "accepted";
}

async function catalogSuites(
  base: { ip: string; port: number; servername: string; identityHost: string },
  protocols: ProbeOutput["protocols"],
  negotiated: string | null,
  negotiatedProtocol: string | null,
): Promise<CipherSuite[]> {
  const found: CipherSuite[] = [];
  if (protocols.tls13 === "yes") {
    const shares = [{ group: 0x001d, key: randomBytes(32) }];
    const answers = await Promise.all(
      TLS13_SUITES.map(async (suite) => {
        const result = await rawHello(base.ip, base.port, base.servername, [0x001d], shares, [suite.id]);
        if ("error" in result || result.cipher !== suite.id) return null;
        return suite.name;
      }),
    );
    for (const name of answers) {
      if (name) found.push({ protocol: "TLSv1.3", name, note: "accepted" });
    }
  }
  if (protocols.tls12 === "yes" || protocols.tls11 === "yes" || protocols.tls10 === "yes") {
    const legacy = protocols.tls12 === "yes" ? "TLSv1.2" : protocols.tls11 === "yes" ? "TLSv1.1" : "TLSv1";
    const answers = await Promise.all(
      TLS12_SUITES.map(async (name) => {
        const result = await handshake({
          ...base,
          minVersion: legacy,
          maxVersion: legacy,
          ciphers: `${name}:@SECLEVEL=0`,
        });
        return result.ok ? { protocol: result.protocol ?? legacy, name } : null;
      }),
    );
    for (const hit of answers) {
      if (hit) found.push({ protocol: hit.protocol, name: hit.name, note: suiteNote(hit.name) });
    }
  }
  if (negotiated) {
    const hit = found.find((suite) => suite.name === negotiated);
    if (hit) hit.note = hit.note === "weak" ? "weak" : "negotiated";
    else found.unshift({ protocol: negotiatedProtocol ?? "TLS", name: negotiated, note: "negotiated" });
  }
  return found;
}

export async function probeEndpoint(input: {
  ip: string;
  port: number;
  host: string;
}): Promise<ProbeOutput> {
  const servername = input.host;
  const identityHost = input.host;
  const base = { ip: input.ip, port: input.port, servername, identityHost };

  const [tls13, tls12, tls11, tls10] = await Promise.all([
    handshake({ ...base, minVersion: "TLSv1.3", maxVersion: "TLSv1.3" }),
    handshake({ ...base, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" }),
    handshake({ ...base, minVersion: "TLSv1.1", maxVersion: "TLSv1.1", ciphers: "DEFAULT:@SECLEVEL=0" }),
    handshake({ ...base, minVersion: "TLSv1", maxVersion: "TLSv1", ciphers: "DEFAULT:@SECLEVEL=0" }),
  ]);

  const protocols = {
    tls13: versionTri(tls13),
    tls12: versionTri(tls12),
    tls11: versionTri(tls11),
    tls10: versionTri(tls10),
  };

  const anyOk = tls13.ok || tls12.ok || tls11.ok || tls10.ok;
  const networkDead = [tls13, tls12, tls11, tls10].every(
    (r) => !r.ok && r.error != null && /timeout|ECONNREFUSED|ENETUNREACH|EHOSTUNREACH|ENOTFOUND/i.test(r.error),
  );

  if (!anyOk && networkDead) {
    return empty(tls13.error ?? tls12.error ?? "unreachable");
  }
  if (!anyOk) {
    return empty("The port answered, but no TLS handshake completed.");
  }

  const preferred = tls13.ok ? tls13 : tls12.ok ? tls12 : tls11.ok ? tls11 : tls10;
  const catalog = catalogSuites(base, protocols, preferred.cipher, preferred.protocol);
  let acceptsCbc: boolean | null = null;
  let acceptsRsa: boolean | null = null;
  let accepts3des: boolean | null = null;
  let rsaHit: { protocol: string; name: string } | null = null;
  if (protocols.tls12 === "yes" || protocols.tls11 === "yes" || protocols.tls10 === "yes") {
    const [cbc, rsa] = await Promise.all([
      handshake({
        ...base,
        minVersion: "TLSv1",
        maxVersion: "TLSv1.2",
        ciphers:
          "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256:@SECLEVEL=0",
      }),
      handshake({
        ...base,
        minVersion: "TLSv1",
        maxVersion: "TLSv1.2",
        ciphers: "AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256:@SECLEVEL=0",
      }),
    ]);
    acceptsCbc = suiteAnswer(cbc);
    acceptsRsa = suiteAnswer(rsa);
    if (rsa.ok && rsa.cipher) rsaHit = { protocol: rsa.protocol ?? "TLS", name: rsa.cipher };
    accepts3des = null;
  }

  const ciphers = await catalog;
  if (rsaHit && !ciphers.some((suite) => suite.name === rsaHit.name && suite.protocol === rsaHit.protocol)) {
    ciphers.push({ protocol: rsaHit.protocol, name: rsaHit.name, note: "weak" });
  }

  const pqc = {
    x25519mlkem768: "untested" as PqcSupport,
    secp256r1mlkem768: "untested" as GroupSupport,
    secp384r1mlkem1024: "untested" as GroupSupport,
    selectedGroup: null as string | null,
  };

  if (protocols.tls13 === "yes") {
    const [only768, prefer768, onlyP256, only1024] = await Promise.all([
      finishedGroup(base, "X25519MLKEM768"),
      finishedGroup(base, "X25519:X25519MLKEM768"),
      finishedGroup(base, "SecP256r1MLKEM768"),
      finishedGroup(base, "SecP384r1MLKEM1024"),
    ]);
    const asGroup = (result: "completed" | "classical" | "absent" | "untested"): GroupSupport =>
      result === "completed" ? "supported" : result === "untested" ? "untested" : "absent";
    pqc.secp256r1mlkem768 = asGroup(onlyP256);
    pqc.secp384r1mlkem1024 = asGroup(only1024);
    if (prefer768 === "completed") {
      pqc.x25519mlkem768 = "preferred";
      pqc.selectedGroup = "X25519MLKEM768";
    } else if (only768 === "completed" && prefer768 === "classical") {
      pqc.x25519mlkem768 = "supported";
      pqc.selectedGroup = "X25519";
    } else if (only768 === "completed") {
      pqc.x25519mlkem768 = "available";
      pqc.selectedGroup = null;
    } else if (only768 === "absent") {
      pqc.x25519mlkem768 = "absent";
    } else if (only768 === "untested" || prefer768 === "untested") {
      pqc.x25519mlkem768 = "untested";
    } else {
      pqc.x25519mlkem768 = "absent";
    }
  }

  const keyExchange =
    pqc.x25519mlkem768 === "preferred"
      ? "X25519MLKEM768 (preferred)"
      : preferred.ephemeral ?? pqc.selectedGroup;

  return {
    reachable: true,
    error: null,
    protocols,
    negotiatedProtocol: preferred.protocol,
    negotiatedCipher: preferred.cipher,
    tls12Cipher: tls12.cipher,
    keyExchange,
    alpn: preferred.alpn,
    acceptsCbc,
    acceptsRsaKeyTransport: acceptsRsa,
    accepts3des,
    ciphers,
    pqc,
    certificate: preferred.certificate,
  };
}

function empty(error: string): ProbeOutput {
  return {
    reachable: false,
    error,
    protocols: { tls10: "unknown", tls11: "unknown", tls12: "unknown", tls13: "unknown" },
    negotiatedProtocol: null,
    negotiatedCipher: null,
    tls12Cipher: null,
    keyExchange: null,
    alpn: null,
    acceptsCbc: null,
    acceptsRsaKeyTransport: null,
    accepts3des: null,
    ciphers: [],
    pqc: {
      x25519mlkem768: "untested",
      secp256r1mlkem768: "untested",
      secp384r1mlkem1024: "untested",
      selectedGroup: null,
    },
    certificate: null,
  };
}
