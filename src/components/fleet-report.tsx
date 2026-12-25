import { BoardReport } from "@/components/board-report";
import { fleetBoardAssets } from "@/lib/crypto/board";
import {
  ACTIONS,
  FINDINGS,
  FLEET,
  WEB_FLAGS,
  WEB_NEGOTIATED,
  WEB_PROFILES,
  type Band,
  type FindingRow,
  type Flag,
  type MixRow,
  type Profile,
} from "@/lib/crypto/fleet-mix";

const BAND_BAR: Record<Band, string> = {
  preferred: "bg-good",
  acceptable: "bg-muted",
  legacy: "bg-brass",
  prohibited: "bg-critical",
};

const BAND_TEXT: Record<Band, string> = {
  preferred: "text-good",
  acceptable: "text-muted",
  legacy: "text-brass",
  prohibited: "text-critical",
};

const SEVERITY_TEXT: Record<FindingRow["severity"], string> = {
  critical: "text-critical",
  high: "text-brass",
  moderate: "text-ink",
  info: "text-good",
};

function bandWord(band: Band): string {
  if (band === "preferred") return "Preferred";
  if (band === "acceptable") return "Acceptable";
  if (band === "legacy") return "Legacy";
  return "Prohibited";
}

function pct(count: number, total: number): string {
  return `${Math.round((count / total) * 1000) / 10}%`;
}

export function FleetReport() {
  return (
    <article className="print-paper">
      <p className="border border-brass bg-surface px-4 py-3 text-sm text-ink">{FLEET.modeNote}</p>

      <header id="report" className="mt-6 border-b border-line pb-6">
        <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">Example</p>
        <h1 className="mt-2 text-4xl leading-tight font-medium">Example</h1>
        <p className="mt-3 max-w-3xl text-muted">
          100 web servers. The hosts are fictional. Every row is a TLS result this collector can produce. A checked green row is a hybrid key exchange the peer would use. Older suites on that same host say deprecate and remove. A hybrid that is only supported says prefer it. Do not remove that group. Green does not cancel a high finding. No command was run. IPsec is not in this example.
        </p>
        <dl className="mt-5 grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <Meta k="Engagement" v={FLEET.engagement} />
          <Meta k="Prepared for" v={FLEET.preparedFor} />
          <Meta k="Observed" v={FLEET.observed} />
          <Meta k="Shelf life" v="Multi-year, may cross 2030" />
        </dl>
      </header>

      <BoardReport
        engagement={FLEET.engagement}
        preparedFor={FLEET.preparedFor}
        observed={FLEET.observed}
        source="example"
        assets={fleetBoardAssets()}
      />

      <div className="no-print mt-10 max-w-xl">
        <p className="text-sm">
          <span className="font-medium">Cipher inventory</span>
          <span className="mt-1 block text-xs text-faint">Part of this example report. It is not the Ciphers page. TLS only.</span>
        </p>
      </div>

      <section className="mt-10" id="web">
          <SectionHead
            kicker="Web servers"
            title="What a current client gets"
            body="One suite per server, 100 total. The server can still accept something weaker than the suite a browser walks away with. That list is under the bars."
          />
          <div className="mt-4 space-y-4">
            {WEB_NEGOTIATED.map((row) => (
              <Bar key={row.id} row={row} total={FLEET.webServers} />
            ))}
          </div>
          <h3 className="mt-8 text-xl font-medium">What is still accepted</h3>
          <p className="mt-2 max-w-3xl text-sm text-muted">These overlap. A server is counted once per condition, not once overall.</p>
          <div className="mt-4 space-y-4">
            {WEB_FLAGS.map((flag) => (
              <FlagBar key={flag.id} flag={flag} />
            ))}
          </div>
          <h3 className="mt-8 text-xl font-medium">How the hundred break down</h3>
          <div className="mt-4 space-y-3">
            {WEB_PROFILES.map((profile) => (
              <ProfileCard key={profile.id} profile={profile} />
            ))}
          </div>
          <p className="mt-4 max-w-3xl text-sm text-muted">
            Certificates are not ciphers. 13 listeners present only an ECDSA P-256 leaf. 3 hybrid edges present ECDSA P-256 on TLS 1.3 and RSA-2048 on the RSA key-transport handshake. 83 present RSA-2048 only. 1 presents RSA-1024 with a SHA-1 signature. RSA-2048 still clears the classical floor. It does not clear the 2030–2035 schedule.
          </p>
        </section>

      <section className="mt-10" id="findings">
        <h2 className="text-2xl font-medium">Findings</h2>
        <div className="mt-4 space-y-3">
          {FINDINGS.map((finding) => (
            <article key={finding.id} className="border border-line bg-surface px-4 py-3">
              <p className={"text-xs font-medium tracking-wide uppercase " + SEVERITY_TEXT[finding.severity]}>
                {finding.severity === "info" ? "Note" : finding.severity}
              </p>
              <h3 className="mt-1 text-lg font-medium">{finding.title}</h3>
              <p className="mt-2 text-sm text-ink">{finding.detail}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="mt-10">
        <h2 className="text-2xl font-medium">What to do</h2>
        <ol className="mt-4 space-y-3">
          {ACTIONS.map((action) => (
            <li key={action.when} className="border border-line bg-surface px-4 py-3">
              <p className="text-xs font-medium tracking-wide text-brass uppercase">{action.when}</p>
              <p className="mt-1 text-sm">{action.text}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="mt-10 border-t border-line pt-6 text-sm text-muted">
        <h2 className="text-xl font-medium text-ink">How to read the mix</h2>
        <div className="mt-3 max-w-3xl space-y-3">
          <p>
            Each bar is the suite a current TLS 1.3 client would negotiate, or a condition the listener still accepts. A server that prefers AES-GCM and still offers CBC is not finished.
          </p>
          <p>
            Green means X25519MLKEM768 is preferred on TLS 1.3 and no weaker proposal was left beside it. AES-GCM is not green. Acceptable means classically fine and not hybrid. Legacy means the strong suite is present and a weaker one is too. Prohibited means TLS 1.0, 3DES, or SHA-1. A green row does not clear a prohibited one. Those say deprecate and remove.
          </p>
          <p>
            X25519MLKEM768 is the TLS 1.3 hybrid (IANA 0x11EC): X25519 plus ML-KEM-768, the group current browsers negotiate. SecP384r1MLKEM1024 is ML-KEM-1024, offered in the same test for national-security systems. It is not a Cisco cipher. This example does not invent either result.
          </p>
          <p>
            IR 8547, finalized 27 October 2026, deprecates RSA, ECDSA, and elliptic-curve Diffie-Hellman after 2030 and disallows them after 2035. A larger RSA key does not move those dates. Aim the first cut at the end of 2027 anyway: new U.S. national-security purchases must be CNSA 2.0 from 1 January 2027, Canadian Phase 2 plans are due 1 April 2027, and NIST’s own pilot closes 31 December 2027. NIST said on 3 December 2026 that a tighter deprecation timeline is coming. It has not published one. Do not score 2027 as if it had replaced 2030.
          </p>
          <p>
            This is not a live HNDL probe. It is not a certification. IKE, SSH, firmware signatures, and code signing are not here. The NSA advisory of 2 December 2026 says to inventory them. This tool does not test them.
          </p>
        </div>
      </section>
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

function SectionHead({ kicker, title, body }: { kicker: string; title: string; body: string }) {
  return (
    <div>
      <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">{kicker}</p>
      <h2 className="mt-2 text-2xl font-medium">{title}</h2>
      <p className="mt-2 max-w-3xl text-sm text-muted">{body}</p>
    </div>
  );
}

function Bar({ row, total }: { row: MixRow; total: number }) {
  const width = `${(row.count / total) * 100}%`;
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3">
        <p className="min-w-0 text-sm font-medium break-all">{row.label}</p>
        <p className={"shrink-0 text-sm tabular-nums " + BAND_TEXT[row.band]}>
          {row.count} · {pct(row.count, total)}
        </p>
      </div>
      <div className="mt-2 h-2 bg-surface-2" role="img" aria-label={`${row.label}, ${row.count} of ${total}`}>
        <div className={"h-2 " + BAND_BAR[row.band]} style={{ width }} />
      </div>
      <p className="mt-1 text-xs text-faint">{row.detail}</p>
    </div>
  );
}

function FlagBar({ flag }: { flag: Flag }) {
  const width = `${(flag.count / flag.total) * 100}%`;
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3">
        <p className="min-w-0 text-sm font-medium">{flag.label}</p>
        <p className={"shrink-0 text-sm tabular-nums " + BAND_TEXT[flag.band]}>
          {flag.count} · {pct(flag.count, flag.total)}
        </p>
      </div>
      <div className="mt-2 h-2 bg-surface-2" role="img" aria-label={`${flag.label}, ${flag.count} of ${flag.total}`}>
        <div className={"h-2 " + BAND_BAR[flag.band]} style={{ width }} />
      </div>
      <p className="mt-1 text-xs text-faint">{flag.note}</p>
    </div>
  );
}

function ProfileCard({ profile }: { profile: Profile }) {
  return (
    <article className="border border-line bg-surface px-4 py-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-base font-medium">{profile.name}</h3>
        <p className={"text-sm tabular-nums " + BAND_TEXT[profile.band]}>
          {profile.count} · {bandWord(profile.band)}
        </p>
      </div>
      <p className="mt-1 text-xs text-faint">{profile.platform}</p>
      <p className="mt-2 text-sm">{profile.accepts}</p>
      <p className="mt-2 text-sm text-muted">{profile.note}</p>
    </article>
  );
}
