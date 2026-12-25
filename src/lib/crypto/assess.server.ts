import { randomUUID } from "node:crypto";
import { composeAssessment } from "./policy";
import { probeEndpoint } from "./probe.server";
import { probeCommands } from "./commands";
import { parseExtraPorts } from "./ports";
import { ATTESTATION, BATCH_SIZE } from "./limits";
import { resolveDrafts, resolveTargets, type ResolvedTarget, type TargetDraft } from "./targets.server";
import type { Assessment, HostResult, ShelfLife } from "./types";

let active = 0;
let batches = 0;
const recentBatches: number[] = [];

/** Unauthenticated callers share one collector. One full public pass fits. A second hammer does not. */
function takeBatchSlot(): void {
  const now = Date.now();
  while (recentBatches.length && now - recentBatches[0] > 60_000) recentBatches.shift();
  if (recentBatches.length >= 48) {
    throw new Error("This collector is busy. Wait a minute before another pass.");
  }
  recentBatches.push(now);
}

function blankHost(target: ResolvedTarget, refused: boolean, error: string | null): HostResult {
  return {
    input: target.input,
    host: target.host,
    port: target.port,
    ip: target.ip,
    reachable: false,
    refused,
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

async function runProbes(targets: ResolvedTarget[]): Promise<HostResult[]> {
  const hosts: HostResult[] = new Array(targets.length);
  let cursor = 0;
  const workers = Math.min(4, Math.max(1, targets.length));

  async function worker() {
    for (;;) {
      const index = cursor;
      cursor += 1;
      if (index >= targets.length) return;
      const target = targets[index];
      if (target.refused || target.error || !target.ip) {
        hosts[index] = blankHost(target, target.refused, target.error);
        continue;
      }
      try {
        const probed = await probeEndpoint({ ip: target.ip, port: target.port, host: target.host });
        const host: HostResult = {
          input: target.input,
          host: target.host,
          port: target.port,
          ip: target.ip,
          refused: false,
          ...probed,
        };
        host.commands = probeCommands(host) ?? [];
        hosts[index] = host;
      } catch (error) {
        hosts[index] = blankHost(
          target,
          false,
          error instanceof Error ? error.message : "The probe failed.",
        );
      }
    }
  }

  await Promise.all(Array.from({ length: workers }, () => worker()));
  return hosts;
}

export async function probeDrafts(drafts: TargetDraft[]): Promise<HostResult[]> {
  if (drafts.length < 1 || drafts.length > BATCH_SIZE) {
    throw new Error(`A batch is one to ${BATCH_SIZE} listeners.`);
  }
  if (batches >= 3) {
    throw new Error("This collector is already working. Wait for the current pass to move.");
  }
  takeBatchSlot();
  batches += 1;
  try {
    const allowPrivate = process.env.SCAN_ALLOW_PRIVATE !== "0";
    const targets = await resolveDrafts(drafts, allowPrivate);
    return await runProbes(targets);
  } finally {
    batches -= 1;
  }
}

export async function assess(input: {
  engagement: string;
  preparedFor: string;
  shelfLife: ShelfLife;
  targets: string;
  port: number;
  webPorts?: boolean;
  extraPorts?: string;
  attested: true;
}): Promise<Assessment> {
  if (active >= 2) {
    throw new Error("Two assessments are already running. Wait for one to finish.");
  }
  takeBatchSlot();
  active += 1;
  try {
    const extra = parseExtraPorts(input.extraPorts ?? "");
    if (extra.error) throw new Error(extra.error);
    const allowPrivate = process.env.SCAN_ALLOW_PRIVATE !== "0";
    const { targets, errors } = await resolveTargets(input.targets, input.port, allowPrivate, {
      webPorts: input.webPorts === true,
      extraPorts: extra.ports,
    });
    if (errors.length) throw new Error(errors[0]);
    if (!targets.length) {
      throw new Error("No targets to test. Enter a hostname, a URL, an address, or a range inside this collector’s cap.");
    }

    const hosts = await runProbes(targets);

    return composeAssessment({
      id: randomUUID(),
      mode: "live",
      engagement: input.engagement,
      preparedFor: input.preparedFor,
      shelfLife: input.shelfLife,
      createdAt: new Date().toISOString(),
      collector: allowPrivate ? "on-network" : "hosted",
      attestation: ATTESTATION,
      hosts,
    });
  } finally {
    active -= 1;
  }
}
