import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { ESTATE_MAX_HOSTS, HOSTED_MAX_HOSTS, hostCap } from "./limits";
import { listenerPorts } from "./ports";

export { ESTATE_MAX_HOSTS, HOSTED_MAX_HOSTS, hostCap };

export interface ResolvedTarget {
  input: string;
  host: string;
  port: number;
  ip: string | null;
  refused: boolean;
  error: string | null;
}

export interface TargetDraft {
  input: string;
  host: string;
  port: number;
}

function capReason(cap: number): string {
  if (cap >= ESTATE_MAX_HOSTS) {
    return `This collector stops at ${cap.toLocaleString("en-US")} listeners in one engagement (a /20). Split anything wider.`;
  }
  return `This demonstration stops at ${cap.toLocaleString("en-US")} listeners in one engagement (a /24). The on-network container and the shell collector accept ${ESTATE_MAX_HOSTS.toLocaleString("en-US")}.`;
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const v = Number(part);
    if (v > 255) return null;
    n = ((n << 8) | v) >>> 0;
  }
  return n;
}

function intToIpv4(n: number): string {
  return [24, 16, 8, 0].map((s) => String((n >>> s) & 255)).join(".");
}

function unwrapMapped(ip: string): string {
  const lower = ip.toLowerCase();
  const dotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(lower);
  if (dotted) return dotted[1];
  const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
  if (!hex) return ip;
  const hi = Number.parseInt(hex[1], 16);
  const lo = Number.parseInt(hex[2], 16);
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}

/** A name that is not a hostname and not a normal IP. Decimal and octal forms can reach loopback. */
export function obfuscatedAddress(host: string): boolean {
  if (/^\d+$/.test(host)) return true;
  if (/^0x[0-9a-f]+$/i.test(host)) return true;
  const parts = host.split(".");
  if (parts.length >= 1 && parts.length <= 4 && parts.every((part) => /^\d+$/.test(part)) && parts.some((part) => /^0\d/.test(part))) {
    return true;
  }
  return false;
}

/** Returns a refusal reason for addresses this collector must never dial. */
export function specialUseReason(ip: string): string | null {
  const plain = unwrapMapped(ip);
  const v4 = ipv4ToInt(plain);
  if (v4 != null) {
    const a = (v4 >>> 24) & 255;
    const b = (v4 >>> 16) & 255;
    if (a === 0) return "unspecified address";
    if (a === 127) return "loopback";
    if (a === 169 && b === 254) return "link-local / metadata range";
    if (a >= 224) return "multicast or reserved";
    return null;
  }
  const lower = plain.toLowerCase();
  if (lower === "::" || lower === "::1") return "loopback";
  if (lower.startsWith("fe80:")) return "link-local";
  if (lower.startsWith("ff")) return "multicast";
  if (lower === "fd00:ec2::254") return "cloud metadata";
  return null;
}

export function privateReason(ip: string): string | null {
  const plain = unwrapMapped(ip);
  const special = specialUseReason(plain);
  if (special) return special;
  const v4 = ipv4ToInt(plain);
  if (v4 != null) {
    const a = (v4 >>> 24) & 255;
    const b = (v4 >>> 16) & 255;
    if (a === 10) return "RFC1918";
    if (a === 172 && b >= 16 && b <= 31) return "RFC1918";
    if (a === 192 && b === 168) return "RFC1918";
    if (a === 100 && b >= 64 && b <= 127) return "carrier-grade NAT";
    return null;
  }
  const lower = plain.toLowerCase();
  if (lower.startsWith("fc") || lower.startsWith("fd")) return "unique local";
  return null;
}

function expandIpv4(token: string, cap: number): string[] | { error: string } {
  const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(token);
  if (cidr) {
    const base = ipv4ToInt(cidr[1]);
    const prefix = Number(cidr[2]);
    if (base == null || prefix < 0 || prefix > 32) return { error: `Could not read ${token}.` };
    const width = 2 ** (32 - prefix);
    if (width > cap) {
      return { error: `${token} expands to ${width.toLocaleString("en-US")} addresses. ${capReason(cap)}` };
    }
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const network = (base & mask) >>> 0;
    const hosts: string[] = [];
    for (let i = 0; i < width; i++) hosts.push(intToIpv4((network + i) >>> 0));
    return hosts;
  }

  const range = /^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$/.exec(token);
  if (range) {
    const start = ipv4ToInt(range[1]);
    const end = ipv4ToInt(range[2]);
    if (start == null || end == null || end < start) return { error: `Could not read range ${token}.` };
    const width = end - start + 1;
    if (width > cap) {
      return { error: `${token} is ${width.toLocaleString("en-US")} addresses. ${capReason(cap)}` };
    }
    const hosts: string[] = [];
    for (let i = start; i <= end; i++) hosts.push(intToIpv4(i));
    return hosts;
  }
  return [token];
}

function parseToken(
  token: string,
  defaultPort: number,
): { input: string; host: string; port: number; explicit: boolean } | { error: string } {
  let text = token.trim();
  if (!text) return { error: "empty" };

  let port = defaultPort;
  let explicit = false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    let url: URL;
    try {
      url = new URL(text);
    } catch {
      return { error: `Could not read ${token}.` };
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      return { error: `${token} is not an HTTP(S) URL. HNDL tests the TLS listener, not the application.` };
    }
    text = url.hostname.replace(/^\[|\]$/g, "");
    if (url.port) {
      port = Number(url.port);
      explicit = true;
    } else {
      port = url.protocol === "http:" ? 80 : 443;
    }
  } else if (text.startsWith("[")) {
    const m = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(text);
    if (!m) return { error: `Could not read ${token}.` };
    text = m[1];
    if (m[2]) {
      port = Number(m[2]);
      explicit = true;
    }
  } else {
    const m = /^(.*):(\d{1,5})$/.exec(text);
    if (m && !m[1].includes(":")) {
      text = m[1];
      port = Number(m[2]);
      explicit = true;
    }
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) return { error: `Bad port in ${token}.` };
  if (!text || text.length > 253 || /\s/.test(text)) return { error: `Could not read ${token}.` };
  if (text.includes("*")) return { error: `${token} is a wildcard. List concrete names.` };
  return { input: token, host: text, port, explicit };
}

export interface PortPolicy {
  webPorts?: boolean;
  extraPorts?: number[];
}

export function parseTargetList(
  raw: string,
  defaultPort: number,
  cap: number,
  policy: PortPolicy = {},
): { drafts: TargetDraft[]; errors: string[] } {
  const chunks = raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const drafts: TargetDraft[] = [];
  const errors: string[] = [];
  const webPorts = policy.webPorts === true;
  const extraPorts = policy.extraPorts ?? [];

  for (const chunk of chunks) {
    const expanded = expandIpv4(chunk, cap);
    if (!Array.isArray(expanded)) {
      errors.push(expanded.error);
      continue;
    }
    const tokens = expanded.length === 1 && expanded[0] === chunk ? [chunk] : expanded;
    for (const token of tokens) {
      const parsed = parseToken(token, defaultPort);
      if ("error" in parsed) {
        if (parsed.error !== "empty") errors.push(parsed.error);
        continue;
      }
      for (const port of listenerPorts({ port: parsed.port, explicit: parsed.explicit, webPorts, extraPorts })) {
        drafts.push({ input: parsed.input, host: parsed.host, port });
      }
    }
  }

  const seen = new Set<string>();
  const unique: TargetDraft[] = [];
  for (const d of drafts) {
    const key = `${d.host.toLowerCase()}:${d.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(d);
  }
  if (unique.length > cap) {
    const scope = webPorts || extraPorts.length ? " after web and custom ports were applied" : "";
    errors.push(`${unique.length.toLocaleString("en-US")} listeners${scope}. ${capReason(cap)}`);
    return { drafts: [], errors };
  }
  return { drafts: unique, errors };
}

const METADATA_NAMES = new Set([
  "metadata.google.internal",
  "metadata.google.com",
  "instance-data",
  "instance-data.ec2.internal",
  "metadata.internal",
]);

export async function resolveDrafts(
  drafts: TargetDraft[],
  allowPrivate: boolean,
): Promise<ResolvedTarget[]> {
  const targets: ResolvedTarget[] = [];

  for (const draft of drafts) {
    const name = draft.host.toLowerCase().replace(/\.$/, "");
    if (obfuscatedAddress(name)) {
      targets.push({
        ...draft,
        ip: null,
        refused: true,
        error: "Refused. That address is not in a form this collector will dial.",
      });
      continue;
    }
    if (METADATA_NAMES.has(name) || name.endsWith(".metadata.google.internal")) {
      targets.push({
        ...draft,
        ip: null,
        refused: true,
        error: "Refused. This name is a cloud metadata service.",
      });
      continue;
    }

    let ip = draft.host;
    if (isIP(draft.host) === 0) {
      try {
        const records = await lookup(draft.host, { all: true, verbatim: true });
        const candidate = records.find((r) => !specialUseReason(r.address) && (allowPrivate || !privateReason(r.address)));
        const blocked = records[0];
        if (!candidate) {
          const why = blocked ? privateReason(blocked.address) || specialUseReason(blocked.address) : "no address";
          targets.push({
            ...draft,
            ip: blocked?.address ?? null,
            refused: true,
            error: `Refused. ${draft.host} resolves to ${blocked?.address ?? "an unusable address"} (${why}).`,
          });
          continue;
        }
        ip = candidate.address;
      } catch {
        targets.push({
          ...draft,
          ip: null,
          refused: false,
          error: `The name ${draft.host} did not resolve from this collector.`,
        });
        continue;
      }
    }

    const special = specialUseReason(ip);
    if (special) {
      targets.push({
        ...draft,
        ip,
        refused: true,
        error: `Refused. ${ip} is ${special}.`,
      });
      continue;
    }
    const priv = privateReason(ip);
    if (priv && !allowPrivate) {
      targets.push({
        ...draft,
        ip,
        refused: true,
        error: `Refused. ${ip} is ${priv}. The hosted collector does not dial private space. Use the on-network container for ranges you are authorized to test.`,
      });
      continue;
    }

    targets.push({ ...draft, ip, refused: false, error: null });
  }

  return targets;
}

export async function resolveTargets(
  raw: string,
  defaultPort: number,
  allowPrivate: boolean,
  policy: PortPolicy = {},
): Promise<{ targets: ResolvedTarget[]; errors: string[] }> {
  const cap = hostCap(allowPrivate);
  const { drafts, errors } = parseTargetList(raw, defaultPort, cap, policy);
  if (errors.length) return { targets: [], errors };
  return { targets: await resolveDrafts(drafts, allowPrivate), errors };
}
