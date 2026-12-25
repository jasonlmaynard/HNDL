import { useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import type { Assessment, Finding, HostResult, Severity } from "@/lib/crypto/types";
import { BoardFromHosts } from "@/components/board-report";
import { CipherChecklist } from "@/components/cipher-checks";
import { cipherChecks } from "@/lib/crypto/board";
import { probeCommands, WEBSITE_TEST } from "@/lib/crypto/commands";
import { comparePasses, scoreLines, targetLines, type ScanChange } from "@/lib/crypto/delta";
import { ATTESTATION, BATCH_SIZE } from "@/lib/crypto/limits";
import { composeAssessment } from "@/lib/crypto/policy";
import { prepareScope, probeBatch } from "@/lib/crypto/scan.functions";
import { getBriefing, saveBriefing } from "@/lib/crypto/store";

const SEVERITY_CLASS: Record<Severity, string> = {
  critical: "border-critical text-critical",
  high: "border-brass text-brass",
  moderate: "border-ink text-ink",
  low: "border-faint text-muted",
  info: "border-good text-good",
};

function label(severity: Severity): string {
  if (severity === "info") return "Note";
  return severity.charAt(0).toUpperCase() + severity.slice(1);
}

function when(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  });
}

function tri(value: HostResult["protocols"]["tls13"]): string {
  if (value === "yes") return "Accepted";
  if (value === "no") return "Refused";
  return "Not tested";
}

function pqcLabel(value: HostResult["pqc"]["x25519mlkem768"]): string {
  if (value === "preferred") return "X25519MLKEM768 selected";
  if (value === "supported") return "X25519MLKEM768 established, not selected";
  if (value === "available") return "X25519MLKEM768 established, selection not measured";
  if (value === "absent") return "not established";
  return "not measured";
}

function groupLabel(value: HostResult["pqc"]["secp256r1mlkem768"]): string {
  if (value === "supported") return "Established";
  if (value === "absent") return "Not established";
  return "Not measured";
}

function keyLine(cert: NonNullable<HostResult["certificate"]>): string {
  if (cert.keyAlgorithm === "EC") return `${cert.curve ?? "EC"}${cert.bits ? ` (${cert.bits})` : ""}`;
  if (cert.bits) return `${cert.keyAlgorithm} ${cert.bits}`;
  return cert.keyAlgorithm;
}

function download(assessment: Assessment) {
  const blob = new Blob([JSON.stringify(assessment, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${assessment.engagement.replace(/[^\w.-]+/g, "-").slice(0, 60) || "hndl"}-briefing.json`;
  link.click();
  URL.revokeObjectURL(url);
}

export function ReportView({ assessment }: { assessment: Assessment }) {
  const navigate = useNavigate();
  const [pending, setPending] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const prior = assessment.priorId ? getBriefing(assessment.priorId) : null;
  const delta = prior ? comparePasses(prior.hosts, assessment.hosts) : null;
  const movement = prior && delta ? scoreLines(prior, assessment) : [];
  const counts = assessment.findings.reduce<Record<Severity, number>>(
    (acc, finding) => {
      acc[finding.severity] += 1;
      return acc;
    },
    { critical: 0, high: 0, moderate: 0, low: 0, info: 0 },
  );

  async function updateScan() {
    setPending(true);
    setError(null);
    setProgress(null);
    try {
      const scope = await prepareScope({
        data: { targets: targetLines(assessment.hosts), port: 443 },
      });
      const hosts: HostResult[] = [];
      for (let index = 0; index < scope.drafts.length; index += BATCH_SIZE) {
        const slice = scope.drafts.slice(index, index + BATCH_SIZE);
        setProgress(
          `${Math.min(index + slice.length, scope.drafts.length).toLocaleString("en-US")} of ${scope.drafts.length.toLocaleString("en-US")}`,
        );
        hosts.push(...(await probeBatch({ data: { drafts: slice } })));
      }
      const next = composeAssessment({
        id: crypto.randomUUID(),
        mode: "live",
        engagement: assessment.engagement,
        preparedFor: assessment.preparedFor,
        shelfLife: assessment.shelfLife,
        createdAt: new Date().toISOString(),
        collector: scope.collector,
        attestation: ATTESTATION,
        hosts,
      });
      next.priorId = assessment.id;
      saveBriefing(next);
      await navigate({ to: "/reports/$id", params: { id: next.id } });
    } catch (caught) {
      const message = caught instanceof Error ? caught.message : "The update did not complete.";
      setError(message.replace(/^Error:\s*/, ""));
    } finally {
      setPending(false);
      setProgress(null);
    }
  }

  return (
    <article className="print-paper">
      {assessment.mode === "illustrative" ? (
        <p className="mb-6 border border-brass bg-surface px-4 py-3 text-sm text-ink">
          Worked example, not a live capture. The hosts are fictional. The findings are produced by the same scoring model a live run uses, so you can read the shape of a briefing before you point HNDL at anything real.
        </p>
      ) : null}

      {assessment.mode === "live" ? (
        <div className="no-print mb-6 flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={pending || assessment.hosts.length === 0}
            onClick={() => void updateScan()}
            className="min-h-11 bg-brass px-4 text-sm font-semibold text-brass-ink disabled:opacity-60"
          >
            {pending ? `Updating ${progress ?? "…"}` : "Update scan"}
          </button>
          <p className="text-sm text-muted">
            Same listeners, a new pass. The earlier briefing stays. Improvements and regressions are listed on the new one.
          </p>
        </div>
      ) : null}
      {error ? (
        <p role="alert" className="mb-6 text-sm text-critical">
          {error}
        </p>
      ) : null}

      {delta && prior ? (
        <section className="mb-8 border border-line bg-surface px-4 py-4">
          <h2 className="text-xl font-medium text-ink">Since the previous pass</h2>
          <p className="mt-2 text-sm text-muted">
            {delta.improved} improvement{delta.improved === 1 ? "" : "s"}, {delta.regressed} regression
            {delta.regressed === 1 ? "" : "s"}, {delta.unchanged} unchanged since {when(prior.createdAt)}. A quiet
            control is not proof it was fixed everywhere.
          </p>
          <ul className="mt-3 space-y-2 text-sm">
            {movement.map((change) => (
              <ChangeRow key={change.text} change={change} />
            ))}
            {delta.changes.map((change) => (
              <ChangeRow key={`${change.host}-${change.text}`} change={change} />
            ))}
            {delta.added.length ? (
              <li className="text-muted">New in this pass: {delta.added.join(", ")}.</li>
            ) : null}
            {delta.removed.length ? (
              <li className="text-muted">No longer in scope: {delta.removed.join(", ")}.</li>
            ) : null}
            {movement.length + delta.changes.length === 0 && delta.added.length === 0 && delta.removed.length === 0 ? (
              <li className="text-muted">No change on the controls this collector watches.</li>
            ) : null}
          </ul>
        </section>
      ) : null}

      <header className="border-b border-line pb-6">
        <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">Risk briefing</p>
        <h1 className="mt-2 text-4xl leading-tight font-medium text-ink">{assessment.engagement}</h1>
        <dl className="mt-5 grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <Meta k="Prepared for" v={assessment.preparedFor} />
          <Meta k="Observed" v={when(assessment.createdAt)} />
          <Meta k="Collector" v={assessment.collector === "hosted" ? "Hosted" : "On-network"} />
          <Meta k="Runtime" v={assessment.runtime ?? "Not recorded on this briefing"} />
          <Meta
            k="Shelf life"
            v={
              assessment.shelfLife === "short"
                ? "Under 12 months"
                : assessment.shelfLife === "long"
                  ? "Must hold past 2035"
                  : "Multi-year, may cross 2030"
            }
          />
        </dl>
      </header>

      <BoardFromHosts
        engagement={assessment.engagement}
        preparedFor={assessment.preparedFor}
        observed={assessment.runtime ? `${when(assessment.createdAt)} · ${assessment.runtime}` : when(assessment.createdAt)}
        source={assessment.mode === "illustrative" ? "example" : "scan"}
        hosts={assessment.hosts}
      />

      <section className="mt-8 grid gap-4 md:grid-cols-2">
        <Score
          kicker="Classical floor"
          value={assessment.classicalGrade}
          detail={
            assessment.classicalScore == null
              ? "No completed handshake"
              : `${assessment.classicalScore} / 100 on the weakest responding host`
          }
          note="SP 800-52, SP 800-131A, RFC 8996. Today's rules. Not a quantum score."
        />
        <Score
          kicker="Quantum exposure"
          value={assessment.quantumLabel}
          detail={
            assessment.quantumExposure == null
              ? "No completed handshake"
              : `${assessment.quantumExposure} / 100 exposure on the worst host`
          }
          note="IR 8547 final, 27 Oct 2026. Higher means more Harvest Now, Decrypt Later risk."
        />
      </section>

      <section className="mt-8">
        <h2 className="text-2xl font-medium">Executive summary</h2>
        <div className="mt-3 max-w-3xl space-y-3 text-base text-ink">
          {assessment.executive.map((paragraph) => (
            <p key={paragraph}>{paragraph}</p>
          ))}
        </div>
      </section>

      <section className="mt-8">
        <h2 className="text-2xl font-medium">What to do</h2>
        <ol className="mt-3 space-y-3">
          {assessment.actions.map((action) => (
            <li key={action.when} className="border border-line bg-surface px-4 py-3">
              <p className="text-xs font-medium tracking-wide text-brass uppercase">{action.when}</p>
              <p className="mt-1 text-sm">{action.text}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="mt-8">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <h2 className="text-2xl font-medium">Findings</h2>
          <p className="text-sm text-muted tabular-nums">
            {counts.critical} critical · {counts.high} high · {counts.moderate} moderate · {counts.low} low · {counts.info} notes
          </p>
        </div>
        <div className="mt-3 space-y-3">
          {assessment.findings.map((finding) => (
            <FindingCard key={finding.id} finding={finding} />
          ))}
          {assessment.findings.length === 0 ? (
            <p className="text-sm text-muted">No findings. That only happens when nothing was in scope.</p>
          ) : null}
        </div>
      </section>

      <section className="mt-8">
        <h2 className="text-2xl font-medium">How these results were collected</h2>
        <div className="mt-3 max-w-3xl space-y-3 text-sm text-ink">
          <p>
            <span className="font-medium">Website.</span> {WEBSITE_TEST}
          </p>
          <p>
            IKE, SSH, firmware signatures, and code signing are not run. A name reached on a TCP port is scored as TLS only.
          </p>
        </div>
        <p className="mt-4 text-sm text-muted">
          {assessment.coverage.requested} submitted · {assessment.coverage.tested} listeners reached ·{" "}
          {assessment.coverage.unreachable} unreachable · {assessment.coverage.refused} refused
        </p>
        <div className="mt-3 space-y-2">
          {assessment.hosts.map((item) => (
            <HostCard key={`${item.host}:${item.port}:${item.input}`} host={item} collected={assessment.mode === "live"} />
          ))}
        </div>
      </section>

      <section className="mt-10 border-t border-line pt-6 text-sm text-muted">
        <h2 className="text-xl font-medium text-ink">Basis and limits</h2>
        <p className="mt-3 max-w-3xl">{assessment.standardsNote}</p>
        <div className="mt-4 max-w-3xl space-y-3">
          <p>
            X25519MLKEM768 (0x11EC) is the Recommended hybrid. On every listener that completes TLS 1.3, the same pass also finishes a handshake for SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024 (0x11ED). Established means that handshake completed on the named group. Not established means the handshake completed and did not finish on that group. Not measured means the probe did not produce a result, or TLS 1.3 itself did not complete. SecP384r1MLKEM1024 is ML-KEM-1024 with P-384, above the recommended parameter. SecP256r1MLKEM768 is the same ML-KEM-768 size on P-256. It is not above the recommended group, and RFC 10024 does not mark it Recommended. Neither result is CNSA 2.0 compliance. Standalone ML-KEM-1024 (0x0202) is not tested.
          </p>
          <p>
            RSA-2048 is the classical minimum in SP 800-131A Rev. 2. It is not a pass under IR 8547. The final report deprecates RSA, ECDSA and elliptic-curve Diffie-Hellman after 2030, and disallows them after 2035, at every approved size. A larger RSA key does not move those dates. TLS 1.1 is already prohibited. TLS 1.3 is required before any hybrid group can be negotiated.
          </p>
          <p>
            This is not a certification or a penetration test. The cipher list is every suite in HNDL’s catalog that the listener selected. A suite that is missing was not accepted from that catalog. It is not proof that every name in the IANA registry is disabled. Anycast, geography and load balancers can show a different listener than the one your users hit. Unreachable targets are coverage gaps.
          </p>
          <p>
            The hosted collector refuses loopback, link-local, cloud-metadata, IPv4-mapped private addresses and other private space, and it stops at 256 listeners. The on-network container and the shell collector accept 4,096, including private ranges you are authorized to test. IR 8547 still deprecates classical key establishment after 2030 and disallows it after 2035. The end of 2027 is the work year already on the calendar — new U.S. national-security purchases must be CNSA 2.0 from 1 January 2027, Canadian Phase 2 plans are due 1 April 2027, and NIST’s own pilot closes 31 December 2027. NIST has not published a replacement for 2030 and 2035. Confirm the primary documents before this briefing is cited in an audit. It is not legal advice.
          </p>
          {assessment.attestation ? <p>{assessment.attestation}</p> : (
            <p>No operator attestation is attached. This copy is illustrative.</p>
          )}
        </div>
      </section>

      <div className="no-print mt-6 flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => window.print()}
          className="min-h-11 border border-line bg-surface px-4 py-2 text-sm font-medium"
        >
          Print briefing
        </button>
        <button
          type="button"
          onClick={() => download(assessment)}
          className="min-h-11 border border-line bg-surface px-4 py-2 text-sm font-medium"
        >
          Download JSON
        </button>
      </div>
    </article>
  );
}

function Meta({ k, v }: { k: string; v: string }) {
  return (
    <div>
      <dt className="text-xs tracking-wide text-faint uppercase">{k}</dt>
      <dd className="mt-1 text-ink">{v}</dd>
    </div>
  );
}

function ChangeRow({ change }: { change: ScanChange }) {
  const tone = change.direction === "improved" ? "text-good" : "text-critical";
  return (
    <li className={tone}>
      <span className="font-medium">{change.direction === "improved" ? "Improved" : "Regressed"}.</span> {change.host}.{" "}
      {change.text}
    </li>
  );
}

function Score({ kicker, value, detail, note }: { kicker: string; value: string; detail: string; note: string }) {
  return (
    <div className="border border-line bg-surface px-4 py-4">
      <p className="text-xs font-medium tracking-[0.14em] text-muted uppercase">{kicker}</p>
      <p className="serif mt-2 text-4xl text-ink">{value}</p>
      <p className="mt-2 text-sm text-ink tabular-nums">{detail}</p>
      <p className="mt-2 text-xs text-faint">{note}</p>
    </div>
  );
}

function FindingCard({ finding }: { finding: Finding }) {
  return (
    <article className={`border border-line border-l-4 bg-surface px-4 py-3 ${SEVERITY_CLASS[finding.severity]}`}>
      <p className="text-xs font-semibold tracking-wide uppercase">{label(finding.severity)}</p>
      <h3 className="mt-1 text-lg font-medium text-ink">{finding.title}</h3>
      <p className="mt-2 text-sm text-ink">{finding.detail}</p>
      <p className="mt-2 text-sm text-muted">{finding.recommendation}</p>
      <p className="mt-2 text-xs text-faint">{finding.citation}</p>
      {finding.hosts.length ? (
        <p className="mt-2 text-xs text-muted">{finding.hosts.join(" · ")}</p>
      ) : null}
    </article>
  );
}

function HostCard({ host, collected }: { host: HostResult; collected: boolean }) {
  const cert = host.certificate;
  return (
    <details className="border border-line bg-surface">
      <summary className="flex cursor-pointer list-none flex-wrap items-baseline justify-between gap-2 px-4 py-3">
        <span className="font-medium text-ink">
          {host.host}
          {host.port === 443 ? "" : `:${host.port}`}
        </span>
        <span className="text-xs text-muted">
          {host.refused
            ? "Refused"
            : host.reachable
              ? `${host.negotiatedProtocol ?? "TLS"} · hybrid ${pqcLabel(host.pqc.x25519mlkem768)}`
              : "No handshake"}
        </span>
        {hybridBadge(host) ? (
          <span className="text-xs font-medium">
            <span className="text-good">{hybridBadge(host)!.lead}</span>
            {hybridBadge(host)!.rest ? <span className="text-risk-med">{hybridBadge(host)!.rest}</span> : null}
          </span>
        ) : null}
      </summary>
      <div className="space-y-3 border-t border-line px-4 py-3 text-sm">
        {host.error ? <p className="text-muted">{host.error}</p> : null}
        {host.ip ? <p className="text-xs text-faint">Connected to {host.ip}</p> : null}
        {host.reachable ? (
          <>
            <dl className="grid gap-3 sm:grid-cols-2">
              <Meta k="TLS 1.0" v={tri(host.protocols.tls10)} />
              <Meta k="TLS 1.1" v={tri(host.protocols.tls11)} />
              <Meta k="TLS 1.2" v={tri(host.protocols.tls12)} />
              <Meta k="TLS 1.3" v={tri(host.protocols.tls13)} />
              <Meta k="Negotiated" v={host.negotiatedCipher ?? "—"} />
              <Meta k="TLS 1.2 suite" v={host.tls12Cipher ?? "—"} />
              <Meta k="Key exchange" v={host.keyExchange ?? "—"} />
              <Meta k="X25519MLKEM768" v={pqcLabel(host.pqc.x25519mlkem768)} />
              <Meta k="SecP256r1MLKEM768" v={groupLabel(host.pqc.secp256r1mlkem768)} />
              <Meta k="SecP384r1MLKEM1024" v={groupLabel(host.pqc.secp384r1mlkem1024)} />
              <Meta k="CBC accepted" v={flag(host.acceptsCbc)} />
              <Meta k="RSA key transport" v={flag(host.acceptsRsaKeyTransport)} />
              <Meta k="3DES accepted" v={flag(host.accepts3des)} />
            </dl>
            {host.protocols.tls13 === "yes" ? <HybridCallout host={host} /> : null}
            {host.pqc.secp384r1mlkem1024 === "supported" &&
            (host.pqc.x25519mlkem768 === "preferred" || host.pqc.x25519mlkem768 === "supported" || host.pqc.x25519mlkem768 === "available") ? (
              <p className="border border-line bg-bg px-3 py-3 text-ink">
                SecP384r1MLKEM1024 was also established. That is ML-KEM-1024 with P-384, above the recommended X25519MLKEM768 parameter. Keep it. It is not CNSA 2.0 compliance.
              </p>
            ) : null}
            {host.pqc.secp256r1mlkem768 === "supported" ? (
              <p className="border border-line bg-bg px-3 py-3 text-ink">
                SecP256r1MLKEM768 was established. That is the same ML-KEM-768 size as the recommended group, on P-256. It is not above X25519MLKEM768, and it is not the Recommended group.
              </p>
            ) : null}
            {cipherChecks(host).length ? (
              <div>
                <p className="text-xs tracking-wide text-faint uppercase">Enabled, with the risk on the row</p>
                <div className="mt-2">
                  <CipherChecklist rows={cipherChecks(host)} />
                </div>
              </div>
            ) : null}
            {cert ? (
              <div className="border-t border-line pt-3">
                <p className="text-xs tracking-wide text-faint uppercase">Certificate</p>
                <p className="mt-1">{cert.subject}</p>
                <p className="text-muted">Issuer {cert.issuer}</p>
                <p className="mt-1">
                  {keyLine(cert)} · {cert.signatureAlgorithm}
                  {cert.daysRemaining != null
                    ? ` · ${cert.daysRemaining < 0 ? `expired ${-cert.daysRemaining}d ago` : `${cert.daysRemaining}d remaining`}`
                    : ""}
                </p>
                <p className="text-muted">{cert.nameOk ? "Name matches" : cert.nameError}</p>
                {cert.san.length ? <p className="text-xs text-faint">{cert.san.join(", ")}</p> : null}
                <p className="text-xs text-faint">SHA-256 {cert.fingerprint256}</p>
              </div>
            ) : null}
          </>
        ) : null}
        <Commands host={host} collected={collected} />
      </div>
    </details>
  );
}

function Commands({ host, collected }: { host: HostResult; collected: boolean }) {
  if (!collected) {
    return (
      <p className="text-xs text-muted">
        No command was run against this host. The row is a TLS example, not a capture.
      </p>
    );
  }
  const lines = host.commands?.length ? host.commands : probeCommands(host);
  if (!lines) {
    return (
      <p className="text-xs text-muted">
        No command was sent. The collector refused this address before opening a socket.
      </p>
    );
  }
  return (
    <div className="border-t border-line pt-3">
      <p className="text-xs text-muted">
        Website test. TCP to {host.ip ?? host.host}:{host.port}, TLS only. openssl was not invoked.
      </p>
      <details className="mt-2" open>
        <summary className="cursor-pointer text-xs tracking-wide text-faint uppercase">
          Commands run on this listener · {lines.length}
        </summary>
        <pre className="mt-2 overflow-x-auto text-xs leading-relaxed text-ink">{lines.join("\n")}</pre>
      </details>
    </div>
  );
}

function hybridBadge(host: HostResult): { lead: string; rest: string } | null {
  if (host.protocols.tls13 !== "yes") return null;
  if (host.pqc.x25519mlkem768 === "supported") {
    return { lead: "", rest: "X25519MLKEM768 supported, not selected" };
  }
  if (host.pqc.x25519mlkem768 !== "preferred") return null;
  const older = olderRows(host);
  return older
    ? { lead: "X25519MLKEM768 selected", rest: " — remove the older rows that still finish" }
    : { lead: "X25519MLKEM768 selected", rest: "" };
}

function olderRows(host: HostResult): boolean {
  return (
    host.protocols.tls10 === "yes" ||
    host.protocols.tls11 === "yes" ||
    host.protocols.tls12 === "yes" ||
    !!host.acceptsCbc ||
    !!host.acceptsRsaKeyTransport ||
    !!host.accepts3des
  );
}

function HybridCallout({ host }: { host: HostResult }) {
  const preferred = host.pqc.x25519mlkem768 === "preferred";
  const supported = host.pqc.x25519mlkem768 === "supported";
  if (preferred && olderRows(host)) {
    return (
      <p className="border border-line bg-bg px-3 py-3 text-ink">
        <span className="text-good">X25519MLKEM768 is selected.</span> HNDL is mitigated for those sessions. Remove TLS 1.0, TLS 1.1, and static-RSA key-transport suites where this path accepted them. Keep TLS 1.2 for named clients. A classical certificate authenticates. It does not establish the session secret. Do not remove the hybrid.
      </p>
    );
  }
  if (preferred) {
    return (
      <p className="border border-good bg-bg px-3 py-3 text-good">
        X25519MLKEM768 is selected. Hybrid key establishment is in place, and HNDL is mitigated on this path. That is the outcome available today. A classical certificate is expected. 3DES was not tested.
      </p>
    );
  }
  if (supported) {
    return (
      <p className="border border-brass bg-bg px-3 py-3 text-ink">
        X25519MLKEM768 is supported, not selected. The mixed handshake finished on X25519. HNDL is not mitigated until clients finish on the hybrid. Do not remove it.
      </p>
    );
  }
  if (host.pqc.x25519mlkem768 === "available") {
    return (
      <p className="border border-brass bg-bg px-3 py-3 text-ink">
        X25519MLKEM768 completed when it was the only group offered. The mixed probe did not finish, so selection against X25519 was not measured.
      </p>
    );
  }
  if (host.pqc.secp384r1mlkem1024 === "supported" || host.pqc.secp256r1mlkem768 === "supported") {
    const which = host.pqc.secp384r1mlkem1024 === "supported" ? "SecP384r1MLKEM1024" : "SecP256r1MLKEM768";
    return (
      <p className="border border-brass bg-bg px-3 py-3 text-ink">
        {which} finished on this path. That is hybrid key establishment for that handshake. It is not CNSA 2.0 compliance, and this collector does not test standalone ML-KEM-1024 (0x0202). Do not remove the group. Add X25519MLKEM768 if browsers must negotiate a hybrid.
      </p>
    );
  }
  if (host.pqc.x25519mlkem768 === "untested") {
    return (
      <p className="border border-line bg-bg px-3 py-3 text-ink">
        The hybrid probe did not produce an attributable result. A timeout or a generic handshake failure is unknown, not proof the group is unsupported.
      </p>
    );
  }
  return (
    <p className="border border-brass bg-bg px-3 py-3 text-ink">
      The hybrid groups were tested. The handshakes did not finish on them, so the rows are empty, the same as TLS 1.1. Only a timeout is marked not measured.
    </p>
  );
}

function flag(value: boolean | null): string {
  if (value == null) return "Not tested";
  return value ? "Yes" : "No";
}
