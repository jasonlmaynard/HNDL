import { cipherActionNote, riskLabel, type BoardRisk, type CipherCheck } from "@/lib/crypto/board";

const RISK_TEXT: Record<BoardRisk, string> = {
  high: "text-risk-high",
  medium: "text-risk-med",
  low: "text-risk-low",
};

export function CipherChecklist({ rows }: { rows: CipherCheck[] }) {
  if (!rows.length) return null;
  return (
    <ul className="space-y-1">
      {rows.map((row) => {
        const pqc = Boolean(row.pqc && row.enabled);
        const note = cipherActionNote(row);
        return (
          <li key={`${row.enabled}-${row.label}`} className="flex items-start gap-2">
            <input
              type="checkbox"
              checked={row.enabled}
              readOnly
              tabIndex={-1}
              aria-label={row.label}
              onChange={() => undefined}
              className={"mt-0.5 size-4 shrink-0 " + (pqc ? "accent-good" : "accent-brass")}
            />
            <span className={pqc ? "text-good" : row.enabled ? "text-ink" : "text-faint"}>
              {row.label}
              {pqc ? <span className="ml-2 text-xs font-medium tracking-wide uppercase">PQC</span> : null}
              {row.risk ? (
                <span className={"ml-2 text-xs font-medium tracking-wide uppercase " + RISK_TEXT[row.risk]}>
                  {riskLabel(row.risk)}
                </span>
              ) : null}
              {note ? (
                <span className={"ml-2 text-xs font-medium " + (row.action === "prefer" ? "text-good" : RISK_TEXT[row.risk!])}>
                  {note}
                </span>
              ) : null}
            </span>
          </li>
        );
      })}
    </ul>
  );
}
