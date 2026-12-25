import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { Shell } from "@/components/shell";
import { CipherChecklist } from "@/components/cipher-checks";
import { cipherChecks } from "@/lib/crypto/board";
import { loadBriefings } from "@/lib/crypto/store";
import type { Assessment } from "@/lib/crypto/types";

export const Route = createFileRoute("/mix")({
  component: CiphersPage,
});

function CiphersPage() {
  const [items, setItems] = useState<Assessment[] | null>(null);
  const [id, setId] = useState("");

  useEffect(() => {
    const loaded = loadBriefings();
    setItems(loaded);
    setId(loaded[0]?.id ?? "");
  }, []);

  const selected = items?.find((item) => item.id === id) ?? null;

  return (
    <Shell>
      <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">Ciphers</p>
      <h1 className="mt-2 text-4xl font-medium">Cipher inventory</h1>
      <p className="mt-3 max-w-2xl text-muted">
        Checked rows are what the collector recorded on the assessment you select. The worked example is not listed here.
      </p>

      {items == null ? <p className="mt-8 text-sm text-faint">Opening saved assessments…</p> : null}
      {items && items.length === 0 ? (
        <p className="mt-8 max-w-xl text-sm text-muted">
          No live assessment yet. Run one from <Link to="/" className="text-brass">Assess</Link>. The example estate, including its cipher breakdown, stays on{" "}
          <Link to="/reports" className="text-brass">Reports</Link>.
        </p>
      ) : null}
      {items && items.length > 0 ? (
        <>
          <label className="mt-8 block max-w-xl text-sm">
            <span className="font-medium">Assessment</span>
            <select
              value={id}
              onChange={(event) => setId(event.target.value)}
              className="mt-2 min-h-11 w-full border border-line bg-bg px-3 text-ink"
            >
              {items.map((item, index) => (
                <option key={item.id} value={item.id}>
                  {index === 0 ? "Current" : "Stored"} — {item.engagement}
                </option>
              ))}
            </select>
          </label>
          {selected ? (
            <div className="mt-8 space-y-4">
              {selected.hosts.map((host) => {
                const rows = cipherChecks(host);
                return (
                  <article key={`${host.host}:${host.port}:${host.input}`} className="border border-line bg-surface px-4 py-3">
                    <h2 className="text-lg font-medium">
                      {host.host}
                      {host.port === 443 ? "" : `:${host.port}`}
                    </h2>
                    <p className="text-xs text-faint">{host.ip ?? "No address"} · {host.refused ? "Not contacted" : host.reachable ? "Handshake" : "No handshake"}</p>
                    {rows.length ? (
                      <div className="mt-3">
                        <CipherChecklist rows={rows} />
                      </div>
                    ) : (
                      <p className="mt-3 text-sm text-muted">{host.error ?? "No cipher rows. The collector did not complete a handshake."}</p>
                    )}
                  </article>
                );
              })}
            </div>
          ) : null}
        </>
      ) : null}
    </Shell>
  );
}
