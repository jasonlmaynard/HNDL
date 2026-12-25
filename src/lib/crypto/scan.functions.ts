import { createServerFn } from "@tanstack/react-start";
import { BATCH_SIZE, hostCap } from "./limits";
import type { HostResult, ShelfLife } from "./types";
import type { TargetDraft } from "./targets.server";

interface ScanInput {
  engagement: string;
  preparedFor: string;
  shelfLife: ShelfLife;
  targets: string;
  port: number;
  webPorts: boolean;
  extraPorts: string;
}

const SCOPE_LIMIT = 512_000;

function readScope(data: { targets?: string; port?: number; webPorts?: boolean; extraPorts?: string }): {
  targets: string;
  port: number;
  webPorts: boolean;
  extraPorts: string;
} {
  const targets = data?.targets?.trim?.() ?? "";
  if (!targets) throw new Error("Add at least one target.");
  if (targets.length > SCOPE_LIMIT) throw new Error("That scope is too long to accept.");
  const port = Number(data?.port ?? 443);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Port is not valid.");
  const extraPorts = typeof data?.extraPorts === "string" ? data.extraPorts.slice(0, 200) : "";
  return { targets, port, webPorts: data?.webPorts === true, extraPorts };
}

function readDrafts(value: unknown): TargetDraft[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > BATCH_SIZE) {
    throw new Error(`A batch is one to ${BATCH_SIZE} listeners.`);
  }
  return value.map((row) => {
    if (!row || typeof row !== "object") throw new Error("Bad batch.");
    const record = row as { input?: unknown; host?: unknown; port?: unknown };
    const host = typeof record.host === "string" ? record.host.trim() : "";
    const input = typeof record.input === "string" && record.input.trim() ? record.input.trim() : host;
    const port = Number(record.port);
    if (!host || host.length > 253 || /[\s/?#\\@]/.test(host)) throw new Error("Bad host in batch.");
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Bad port in batch.");
    return { input: input.slice(0, 300), host, port };
  });
}

export const prepareScope = createServerFn({ method: "POST" })
  .validator((data: { targets: string; port: number; webPorts?: boolean; extraPorts?: string }) =>
    readScope(data ?? {}),
  )
  .handler(async ({ data }) => {
    const { parseTargetList } = await import("./targets.server");
    const { parseExtraPorts } = await import("./ports");
    const allowPrivate = process.env.SCAN_ALLOW_PRIVATE !== "0";
    const cap = hostCap(process.env.SCAN_ALLOW_PRIVATE === "1");
    const extra = parseExtraPorts(data.extraPorts);
    if (extra.error) throw new Error(extra.error);
    const { drafts, errors } = parseTargetList(data.targets, data.port, cap, {
      webPorts: data.webPorts,
      extraPorts: extra.ports,
    });
    if (errors.length) throw new Error(errors[0]);
    if (!drafts.length) {
      throw new Error("No targets to test. Enter a hostname, a URL, an address, or a range inside this collector’s cap.");
    }
    return {
      drafts,
      cap,
      collector: allowPrivate ? ("on-network" as const) : ("hosted" as const),
    };
  });

export const probeBatch = createServerFn({ method: "POST" })
  .validator((data: { drafts: TargetDraft[] }) => ({ drafts: readDrafts(data?.drafts) }))
  .handler(async ({ data }): Promise<HostResult[]> => {
    const { probeDrafts } = await import("./assess.server");
    return probeDrafts(data.drafts);
  });

export const runAssessment = createServerFn({ method: "POST" })
  .validator((data: ScanInput): ScanInput => {
    const engagement = data?.engagement?.trim?.() ?? "";
    if (!engagement) throw new Error("Name the engagement.");
    if (engagement.length > 120) throw new Error("Engagement name is too long.");
    const scope = readScope(data ?? {});
    const shelf = data?.shelfLife;
    if (shelf !== "short" && shelf !== "multi" && shelf !== "long") {
      throw new Error("Choose how long the data must stay confidential.");
    }
    const preparedFor = (data?.preparedFor ?? "").trim().slice(0, 120) || "Internal review";
    return { engagement, preparedFor, shelfLife: shelf, ...scope };
  })
  .handler(async ({ data }) => {
    const { assess } = await import("./assess.server");
    return assess({ ...data, attested: true });
  });