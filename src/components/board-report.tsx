import { useMemo, useState } from "react";
import {
  assetsFromAssessment,
  countRisks,
  describeBoard,
  recommendationGroups,
  riskLabel,
  type BoardAsset,
  type BoardFamily,
  type BoardRisk,
  type BoardSource,
} from "@/lib/crypto/board";
import { CipherChecklist } from "@/components/cipher-checks";
import { probeCommands } from "@/lib/crypto/commands";
import type { HostResult } from "@/lib/crypto/types";

const RISK_TEXT: Record<BoardRisk, string> = {
  high: "text-risk-high",
  medium: "text-risk-med",
  low: "text-risk-low",
};

const RISK_BAR: Record<BoardRisk, string> = {
  high: "bg-risk-high",
  medium: "bg-risk-med",
  low: "bg-risk-low",
};

const FAMILY_LABEL: Record<BoardFamily, string> = {
  web: "Web",
  cisco: "Cisco VPN",
  fortinet: "Fortinet VPN",
  scanned: "Scanned",
};

const RANK: Record<BoardRisk, number> = { high: 0, medium: 1, low: 2 };

export function BoardReport({
  engagement,
  preparedFor,
  observed,
  source,
  assets,
}: {
  engagement: string;
  preparedFor: string;
  observed: string;
  source: BoardSource;
  assets: BoardAsset[];
}) {
  const [risk, setRisk] = useState<"all" | BoardRisk>("all");
  const [family, setFamily] = useState<"all" | BoardFamily>("all");
  const [query, setQuery] = useState("");
  const [pdfBusy, setPdfBusy] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);

  const counts = countRisks(assets);
  const families = useMemo(() => {
    const present = new Set(assets.map((asset) => asset.family));
    return (["web", "cisco", "fortinet", "scanned"] as const).filter((item) => present.has(item));
  }, [assets]);

  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return assets
      .filter((asset) => (risk === "all" ? true : asset.risk === risk))
      .filter((asset) => (family === "all" ? true : asset.family === family))
      .filter((asset) => {
        if (!needle) return true;
        return `${asset.hostname} ${asset.ip} ${asset.service} ${asset.ciphers} ${asset.checks?.map((row) => row.label).join(" ") ?? ""} ${asset.recommendation}`
          .toLowerCase()
          .includes(needle);
      })
      .sort((a, b) => RANK[a.risk] - RANK[b.risk] || a.hostname.localeCompare(b.hostname));
  }, [assets, risk, family, query]);

  const groups = recommendationGroups(shown);
  const narrative = describeBoard(assets, source);
  const scopeNote =
    shown.length === assets.length
      ? `All ${assets.length} services`
      : `Filtered view, ${shown.length} of ${assets.length}`;

  async function onPdf() {
    setPdfBusy(true);
    setPdfError(null);
    try {
      const { downloadBoardPdf } = await import("@/lib/crypto/board-pdf");
      await downloadBoardPdf({
        engagement,
        preparedFor,
        observed,
        source,
        assets: shown,
        scopeNote,
      });
    } catch (caught) {
      setPdfError(caught instanceof Error ? caught.message : "The PDF could not be built.");
    } finally {
      setPdfBusy(false);
    }
  }

  return (
    <section className="mt-8">
      <h2 className="text-2xl font-medium">Risk for the board</h2>
      <p className="mt-2 max-w-3xl text-sm text-muted">
        Red is high. Orange is medium. Blue is low. A green cipher row is a hybrid key exchange the peer would use. It does not clear the host. Checked older rows say deprecate and remove. A hybrid that is only supported says prefer it. Do not remove that group.
      </p>

      <div className="mt-4 grid gap-3 sm:grid-cols-3">
        <Tile risk="high" count={counts.high} total={assets.length} caption="Fix this quarter" />
        <Tile risk="medium" count={counts.medium} total={assets.length} caption="PQC program" />
        <Tile risk="low" count={counts.low} total={assets.length} caption="Sustain, not finished" />
      </div>

      <div className="mt-5 max-w-3xl space-y-3 text-sm text-ink">
        {narrative.map((paragraph) => (
          <p key={paragraph}>{paragraph}</p>
        ))}
      </div>

      <div className="mt-6">
        <h3 className="text-xl font-medium">Recommendation summary</h3>
        <ul className="mt-3 space-y-2">
          {groups.map((group) => (
            <li key={`${group.risk}-${group.text}`} className="border border-line bg-surface px-4 py-3">
              <p className={"text-xs font-medium tracking-wide uppercase " + RISK_TEXT[group.risk]}>
                {riskLabel(group.risk)} · {group.hosts.join(", ")}
              </p>
              <p className="mt-1 text-sm">{group.text}</p>
            </li>
          ))}
        </ul>
      </div>

      <div className="mt-8">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <h3 className="text-xl font-medium">Services</h3>
          <p className="text-sm text-muted tabular-nums">
            {shown.length} of {assets.length}
          </p>
        </div>
        <div className="no-print mt-3 flex flex-wrap gap-2" role="group" aria-label="Risk">
          <FilterButton pressed={risk === "all"} onClick={() => setRisk("all")} label={`All ${assets.length}`} />
          <FilterButton pressed={risk === "high"} onClick={() => setRisk("high")} label={`High ${counts.high}`} tone="high" />
          <FilterButton pressed={risk === "medium"} onClick={() => setRisk("medium")} label={`Medium ${counts.medium}`} tone="medium" />
          <FilterButton pressed={risk === "low"} onClick={() => setRisk("low")} label={`Low ${counts.low}`} tone="low" />
        </div>
        {families.length > 1 ? (
          <div className="no-print mt-2 flex flex-wrap gap-2" role="group" aria-label="Service family">
            <FilterButton pressed={family === "all"} onClick={() => setFamily("all")} label="All services" />
            {families.map((item) => (
              <FilterButton
                key={item}
                pressed={family === item}
                onClick={() => setFamily(item)}
                label={FAMILY_LABEL[item]}
              />
            ))}
          </div>
        ) : null}
        <label className="no-print mt-3 block text-sm">
          <span className="text-muted">Find a host, address, or cipher</span>
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="mt-2 min-h-11 w-full border border-line bg-bg px-3 text-ink"
          />
        </label>

        <div className="mt-4 space-y-2 md:hidden">
          {shown.map((asset) => (
            <AssetCard key={asset.id} asset={asset} />
          ))}
        </div>
        <div className="mt-4 hidden max-w-full overflow-x-auto md:block">
          <table className="w-full min-w-[720px] border-collapse text-left text-sm">
            <caption className="sr-only">Hostname, address, service, ciphers, risk, and recommendation</caption>
            <thead>
              <tr className="border-b border-line text-xs tracking-wide text-faint uppercase">
                <th className="min-w-[12rem] py-2 pr-3 font-medium whitespace-nowrap">Hostname</th>
                <th className="py-2 pr-3 font-medium">IP address</th>
                <th className="py-2 pr-3 font-medium">Service</th>
                <th className="py-2 pr-3 font-medium">Ciphers</th>
                <th className="py-2 pr-3 font-medium">Risk</th>
                <th className="py-2 font-medium">Recommendation</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((asset) => (
                <tr key={asset.id} className="border-b border-line align-top">
                  <td className="min-w-[12rem] py-3 pr-3 font-medium whitespace-nowrap">{asset.hostname}</td>
                  <td className="py-3 pr-3 tabular-nums whitespace-nowrap">{asset.ip}</td>
                  <td className="py-3 pr-3">{asset.service}</td>
                  <td className="max-w-lg py-3 pr-3 text-muted">{asset.checks?.length ? <CipherChecklist rows={asset.checks} /> : asset.ciphers}</td>
                  <td className={"py-3 pr-3 font-medium whitespace-nowrap " + RISK_TEXT[asset.risk]}>{riskLabel(asset.risk)}</td>
                  <td className="max-w-md py-3 text-pretty leading-relaxed">{asset.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {shown.length === 0 ? <p className="mt-3 text-sm text-muted">Nothing in this view.</p> : null}
      </div>

      <div className="no-print mt-4 flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={onPdf}
          disabled={pdfBusy || shown.length === 0}
          className="min-h-11 bg-brass px-4 py-2 text-sm font-semibold text-brass-ink disabled:opacity-60"
        >
          {pdfBusy ? "Building PDF…" : "Download PDF"}
        </button>
        <p className="text-xs text-faint">The PDF is the leave-behind. It uses the rows in this view.</p>
      </div>
      {pdfError ? (
        <p role="alert" className="mt-2 text-sm text-critical">
          {pdfError}
        </p>
      ) : null}
    </section>
  );
}

export function BoardFromHosts({
  engagement,
  preparedFor,
  observed,
  source,
  hosts,
}: {
  engagement: string;
  preparedFor: string;
  observed: string;
  source: BoardSource;
  hosts: HostResult[];
}) {
  return (
    <BoardReport
      engagement={engagement}
      preparedFor={preparedFor}
      observed={observed}
      source={source}
      assets={hosts.map((host) => {
        const asset = assetsFromAssessment([host])[0];
        if (source !== "scan") return { ...asset, commands: undefined };
        const commands = host.commands?.length ? host.commands : probeCommands(host);
        return commands ? { ...asset, commands } : asset;
      })}
    />
  );
}

function Tile({ risk, count, total, caption }: { risk: BoardRisk; count: number; total: number; caption: string }) {
  const share = total ? Math.round((count / total) * 100) : 0;
  return (
    <div className="border border-line bg-surface">
      <div className={"h-1 " + RISK_BAR[risk]} />
      <div className="px-4 py-4">
        <p className={"text-xs font-medium tracking-[0.16em] uppercase " + RISK_TEXT[risk]}>{riskLabel(risk)}</p>
        <p className={"mt-1 text-4xl font-medium tabular-nums " + RISK_TEXT[risk]}>{count}</p>
        <p className="mt-1 text-sm text-muted">
          {share}% · {caption}
        </p>
      </div>
    </div>
  );
}

function FilterButton({
  pressed,
  onClick,
  label,
  tone,
}: {
  pressed: boolean;
  onClick: () => void;
  label: string;
  tone?: BoardRisk;
}) {
  const toneClass = tone ? RISK_TEXT[tone] : "text-ink";
  return (
    <button
      type="button"
      aria-pressed={pressed}
      onClick={onClick}
      className={
        "min-h-11 px-3 text-sm font-medium " +
        (pressed ? "border border-line bg-surface-2 " : "border border-line ") +
        toneClass
      }
    >
      {label}
    </button>
  );
}

function AssetCard({ asset }: { asset: BoardAsset }) {
  return (
    <article className="border border-line bg-surface px-4 py-3">
      <div className="flex items-start justify-between gap-3">
        <h4 className="min-w-0 font-medium break-all">{asset.hostname}</h4>
        <p className={"shrink-0 text-sm font-medium " + RISK_TEXT[asset.risk]}>{riskLabel(asset.risk)}</p>
      </div>
      <p className="mt-1 text-xs text-faint tabular-nums">
        {asset.ip} · {asset.service}
      </p>
      {asset.checks?.length ? (
        <div className="mt-2">
          <CipherChecklist rows={asset.checks} />
        </div>
      ) : (
        <p className="mt-2 text-sm text-muted">{asset.ciphers}</p>
      )}
      <p className="mt-2 text-sm">{asset.recommendation}</p>
    </article>
  );
}
