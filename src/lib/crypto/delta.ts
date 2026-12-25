import type { Assessment, HostResult, PqcSupport, Tri } from "./types";

export interface ScanChange {
  host: string;
  direction: "improved" | "regressed";
  text: string;
}

export interface ScanDelta {
  improved: number;
  regressed: number;
  unchanged: number;
  added: string[];
  removed: string[];
  changes: ScanChange[];
}

function key(host: { host: string; port: number }): string {
  return host.port === 443 ? host.host : `${host.host}:${host.port}`;
}

function pqcRank(value: PqcSupport): number {
  if (value === "preferred") return 3;
  if (value === "supported") return 2;
  if (value === "absent") return 1;
  return 0;
}

function pqcWord(value: PqcSupport): string {
  if (value === "preferred") return "prefers X25519MLKEM768";
  if (value === "supported") return "supports X25519MLKEM768";
  if (value === "absent") return "does not offer X25519MLKEM768";
  return "was not tested for X25519MLKEM768";
}

export function comparePasses(before: HostResult[], after: HostResult[]): ScanDelta {
  const prior = new Map(before.map((host) => [key(host), host]));
  const next = new Map(after.map((host) => [key(host), host]));
  const changes: ScanChange[] = [];
  let unchanged = 0;

  for (const [name, now] of next) {
    const was = prior.get(name);
    if (!was) continue;
    const start = changes.length;
    if (!was.reachable && now.reachable) {
      changes.push({ host: name, direction: "improved", text: "A handshake completed. It was a coverage gap." });
    } else if (was.reachable && !now.reachable) {
      changes.push({ host: name, direction: "regressed", text: "No handshake completed. The earlier pass did." });
    } else if (was.reachable && now.reachable) {
      protocol(changes, name, "TLS 1.0", was.protocols.tls10, now.protocols.tls10, true);
      protocol(changes, name, "TLS 1.1", was.protocols.tls11, now.protocols.tls11, true);
      protocol(changes, name, "TLS 1.3", was.protocols.tls13, now.protocols.tls13, false);
      suite(changes, name, "3DES", was.accepts3des, now.accepts3des);
      suite(changes, name, "static RSA key transport", was.acceptsRsaKeyTransport, now.acceptsRsaKeyTransport);
      suite(changes, name, "a CBC suite", was.acceptsCbc, now.acceptsCbc);
      hybrid(changes, name, was.pqc.x25519mlkem768, now.pqc.x25519mlkem768);
    }
    if (changes.length === start) unchanged += 1;
  }

  const added = [...next.keys()].filter((name) => !prior.has(name));
  const removed = [...prior.keys()].filter((name) => !next.has(name));
  const improved = changes.filter((change) => change.direction === "improved").length;
  const regressed = changes.filter((change) => change.direction === "regressed").length;
  return { improved, regressed, unchanged, added, removed, changes };
}

function protocol(
  changes: ScanChange[],
  host: string,
  label: string,
  was: Tri,
  now: Tri,
  acceptedIsBad: boolean,
): void {
  if (was === now || was === "unknown" || now === "unknown") return;
  const turnedOn = was !== "yes" && now === "yes";
  const turnedOff = was === "yes" && now !== "yes";
  if (!turnedOn && !turnedOff) return;
  const badDirection = acceptedIsBad ? turnedOn : turnedOff;
  changes.push({
    host,
    direction: badDirection ? "regressed" : "improved",
    text: turnedOn ? `${label} is now accepted.` : `${label} is no longer accepted.`,
  });
}

function suite(
  changes: ScanChange[],
  host: string,
  label: string,
  was: boolean | null,
  now: boolean | null,
): void {
  if (was == null || now == null || was === now) return;
  changes.push({
    host,
    direction: now ? "regressed" : "improved",
    text: now ? `${label} is selected again.` : `${label} is no longer selected.`,
  });
}

function hybrid(changes: ScanChange[], host: string, was: PqcSupport, now: PqcSupport): void {
  if (was === "untested" || now === "untested" || was === now) return;
  const direction = pqcRank(now) > pqcRank(was) ? "improved" : "regressed";
  changes.push({
    host,
    direction,
    text: `Hybrid key exchange moved from “${pqcWord(was)}” to “${pqcWord(now)}”.`,
  });
}

export function scoreLines(before: Assessment, after: Assessment): ScanChange[] {
  const lines: ScanChange[] = [];
  if (before.classicalScore != null && after.classicalScore != null && before.classicalScore !== after.classicalScore) {
    const up = after.classicalScore > before.classicalScore;
    lines.push({
      host: "Estate",
      direction: up ? "improved" : "regressed",
      text: `Classical floor on the weakest host moved from ${before.classicalScore} to ${after.classicalScore}.`,
    });
  }
  if (before.quantumExposure != null && after.quantumExposure != null && before.quantumExposure !== after.quantumExposure) {
    const down = after.quantumExposure < before.quantumExposure;
    lines.push({
      host: "Estate",
      direction: down ? "improved" : "regressed",
      text: `Quantum exposure on the worst host moved from ${before.quantumExposure} to ${after.quantumExposure}.`,
    });
  }
  return lines;
}

export function targetLines(hosts: HostResult[]): string {
  return hosts
    .map((host) => {
      const name = host.host.includes(":") ? `[${host.host}]` : host.host;
      return host.port === 443 ? name : `${name}:${host.port}`;
    })
    .join("\n");
}
