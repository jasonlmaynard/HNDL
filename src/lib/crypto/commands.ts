import type { HostResult } from "./types";

/**
 * The calls a website assessment makes. Placeholders are filled per host.
 * The openssl command is not invoked. Hybrid handshakes use Node's OpenSSL 3.5.
 * IKE is not one of these calls.
 */
export const METHOD_COMMANDS = [
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.3 maxVersion=TLSv1.3 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.2 maxVersion=TLSv1.2 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.1 maxVersion=TLSv1.1 ciphers=DEFAULT:@SECLEVEL=0 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1 maxVersion=TLSv1 ciphers=DEFAULT:@SECLEVEL=0 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1 maxVersion=TLSv1.2 ciphers=CBC-list rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1 maxVersion=TLSv1.2 ciphers=RSA-cipher-suites rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.3 maxVersion=TLSv1.3 ecdhCurve=X25519MLKEM768 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.3 maxVersion=TLSv1.3 ecdhCurve=X25519:X25519MLKEM768 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.3 maxVersion=TLSv1.3 ecdhCurve=SecP256r1MLKEM768 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.3 maxVersion=TLSv1.3 ecdhCurve=SecP384r1MLKEM1024 rejectUnauthorized=false",
  "ClientHello {ip}:{port} SNI={name} cipher=one-TLS-1.3-suite groups=0x001D key_share=X25519",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.2 maxVersion=TLSv1.2 ciphers=DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.2 maxVersion=TLSv1.2 ciphers=DHE-RSA-AES256-GCM-SHA384:@SECLEVEL=0 rejectUnauthorized=false",
  "node:tls connect {ip}:{port} servername={name} minVersion=TLSv1.2 maxVersion=TLSv1.2 ciphers=one-TLS-1.2-suite:@SECLEVEL=0 rejectUnauthorized=false",
];

export const WEBSITE_TEST =
  "A website is a TCP connection to the address this collector resolved and then pinned. It opens Node tls.connect with the version pinned: TLS 1.3, TLS 1.2, TLS 1.1, then TLS 1.0. A protocol_version alert is recorded as unsupported. A generic handshake failure is unknown. If anything older than TLS 1.3 completes, it offers a CBC list and a static-RSA key-transport list, then the TLS 1.2 catalog, including DHE-RSA-AES128-GCM-SHA256 (0x009E) and DHE-RSA-AES256-GCM-SHA384 (0x009F). Those two are the only finite-field DHE suites offered, and only in TLS 1.2. 3DES is not in the catalog, so it is untested, not a pass. If TLS 1.3 completes, Node finishes a hybrid handshake for X25519MLKEM768, then one that offers X25519 first, then SecP256r1MLKEM768, then SecP384r1MLKEM1024. The openssl command is not run.";

/** Kept identical to the lists probe.server.ts actually offers. */
const CBC =
  "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256:@SECLEVEL=0";
const RSA_KT = "AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256:@SECLEVEL=0";
const TLS13 = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_CCM_SHA256"];
const TLS12 = [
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

function endpoint(host: HostResult): { target: string; sni: string } {
  return { target: `${host.ip ?? host.host}:${host.port}`, sni: host.host };
}

function tls(target: string, sni: string, min: string, max: string, ciphers?: string): string {
  const cipher = ciphers ? ` ciphers=${ciphers}` : "";
  return `node:tls connect ${target} servername=${sni} minVersion=${min} maxVersion=${max}${cipher} rejectUnauthorized=false`;
}

/**
 * The calls the portal collector makes. Hybrid groups are full handshakes in
 * Node's OpenSSL 3.5. It does not shell out to the openssl command.
 */
export function probeCommands(host: HostResult): string[] | null {
  if (host.refused) return null;
  const { target, sni } = endpoint(host);
  const lines = [
    tls(target, sni, "TLSv1.3", "TLSv1.3"),
    tls(target, sni, "TLSv1.2", "TLSv1.2"),
    tls(target, sni, "TLSv1.1", "TLSv1.1", "DEFAULT:@SECLEVEL=0"),
    tls(target, sni, "TLSv1", "TLSv1", "DEFAULT:@SECLEVEL=0"),
  ];
  if (!host.reachable) return lines;
  const pre13 = host.protocols.tls12 === "yes" || host.protocols.tls11 === "yes" || host.protocols.tls10 === "yes";
  if (pre13) {
    lines.push(tls(target, sni, "TLSv1", "TLSv1.2", CBC));
    lines.push(tls(target, sni, "TLSv1", "TLSv1.2", RSA_KT));
  }
  if (host.protocols.tls13 === "yes") {
    lines.push(`${tls(target, sni, "TLSv1.3", "TLSv1.3")} ecdhCurve=X25519MLKEM768`);
    lines.push(`${tls(target, sni, "TLSv1.3", "TLSv1.3")} ecdhCurve=X25519:X25519MLKEM768`);
    lines.push(`${tls(target, sni, "TLSv1.3", "TLSv1.3")} ecdhCurve=SecP256r1MLKEM768`);
    lines.push(`${tls(target, sni, "TLSv1.3", "TLSv1.3")} ecdhCurve=SecP384r1MLKEM1024`);
    for (const name of TLS13) {
      lines.push(`ClientHello ${target} SNI=${sni} cipher=${name} groups=0x001D key_share=X25519`);
    }
  }
  if (pre13) {
    for (const name of TLS12) {
      lines.push(tls(target, sni, "TLSv1.2", "TLSv1.2", `${name}:@SECLEVEL=0`));
    }
  }
  return lines;
}
