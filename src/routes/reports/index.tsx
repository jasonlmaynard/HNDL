import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { Shell } from "@/components/shell";
import { deleteBriefing, loadBriefings } from "@/lib/crypto/store";
import type { Assessment } from "@/lib/crypto/types";

export const Route = createFileRoute("/reports/")({ component: Reports });

function Reports() {
  const [items, setItems] = useState<Assessment[] | null>(null);

  useEffect(() => {
    setItems(loadBriefings());
  }, []);

  const live = items ?? [];
  const current = live[0];
  const stored = live.slice(1);
  const exampleIsCurrent = items != null && live.length === 0;

  return (
    <Shell>
      <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">Reports</p>
      <h1 className="mt-2 text-4xl font-medium">Briefings</h1>
      <p className="mt-3 max-w-2xl text-muted">
        {items == null
          ? "Opening saved briefings."
          : exampleIsCurrent
            ? "Example is the assessment on the table until a live scan finishes. The next finished scan becomes current. Earlier live briefings stay here for review."
            : "The newest live briefing is current. Older ones stay stored in this browser. Example stays available, and it is labeled as fiction."}
      </p>

      <ul className="mt-8 space-y-3">
        <ExampleRow
          kicker={exampleIsCurrent ? "Current assessment" : "Example"}
          title="Example"
          detail="100 HTTPS servers. Fictional hosts. TLS only. Cipher inventory is on the report."
        />
        {items == null ? <li className="text-sm text-faint">Opening saved briefings…</li> : null}
        {current ? (
          <BriefingRow
            item={current}
            kicker="Current"
            onDelete={() => {
              deleteBriefing(current.id);
              setItems(loadBriefings());
            }}
          />
        ) : null}
        {stored.map((item) => (
          <BriefingRow
            key={item.id}
            item={item}
            kicker="Stored for review"
            onDelete={() => {
              deleteBriefing(item.id);
              setItems(loadBriefings());
            }}
          />
        ))}
      </ul>
    </Shell>
  );
}

function ExampleRow({ kicker, title, detail }: { kicker: string; title: string; detail: string }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 border border-line bg-surface px-4 py-3">
      <div>
        <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">{kicker}</p>
        <Link to="/example" className="text-lg font-medium text-ink">
          {title}
        </Link>
        <p className="text-xs text-faint">{detail}</p>
      </div>
      <Link to="/example" className="inline-flex min-h-11 items-center bg-brass px-3 text-sm font-semibold text-brass-ink">
        Open
      </Link>
    </li>
  );
}

function BriefingRow({ item, kicker, onDelete }: { item: Assessment; kicker: string; onDelete: () => void }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 border border-line bg-surface px-4 py-3">
      <div>
        <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">{kicker}</p>
        <Link to="/reports/$id" params={{ id: item.id }} className="text-lg font-medium text-ink">
          {item.engagement}
        </Link>
        <p className="text-xs text-faint">
          {item.priorId ? "Updated pass · " : "Live · "}
          {item.classicalGrade} classical · {item.quantumLabel} · {item.coverage.tested} listeners reached
        </p>
      </div>
      <div className="flex gap-2">
        <Link
          to="/reports/$id"
          params={{ id: item.id }}
          className="inline-flex min-h-11 items-center bg-brass px-3 text-sm font-semibold text-brass-ink"
        >
          Open
        </Link>
        <button type="button" onClick={onDelete} className="min-h-11 px-3 text-sm text-muted">
          Remove
        </button>
      </div>
    </li>
  );
}
