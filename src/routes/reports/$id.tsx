import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { Shell } from "@/components/shell";
import { ReportView } from "@/components/report-view";
import { SAMPLE_ID, sampleAssessment } from "@/lib/crypto/sample";
import { getBriefing } from "@/lib/crypto/store";
import type { Assessment } from "@/lib/crypto/types";

export const Route = createFileRoute("/reports/$id")({ component: ReportPage });

function ReportPage() {
  const { id } = Route.useParams();
  const [item, setItem] = useState<Assessment | null | undefined>(undefined);

  useEffect(() => {
    if (id === SAMPLE_ID) {
      setItem(sampleAssessment());
      return;
    }
    setItem(getBriefing(id));
  }, [id]);

  return (
    <Shell>
      {item === undefined ? <p className="text-sm text-faint">Opening the briefing…</p> : null}
      {item === null ? (
        <div>
          <h1 className="text-3xl font-medium">This briefing is not in this browser.</h1>
          <p className="mt-3 max-w-xl text-muted">
            Live results are stored locally. A briefing opened on another device will not be here.
          </p>
          <Link to="/reports" className="mt-4 inline-flex min-h-11 items-center text-brass">
            Back to reports
          </Link>
        </div>
      ) : null}
      {item ? <ReportView assessment={item} /> : null}
    </Shell>
  );
}
