import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { Shell } from "@/components/shell";
import { composeAssessment } from "@/lib/crypto/policy";
import { ATTESTATION, BATCH_SIZE } from "@/lib/crypto/limits";
import { WEB_PORTS } from "@/lib/crypto/ports";
import { prepareScope, probeBatch } from "@/lib/crypto/scan.functions";
import { loadBriefings, saveBriefing } from "@/lib/crypto/store";
import type { Assessment, HostResult, ShelfLife } from "@/lib/crypto/types";

export const Route = createFileRoute("/")({ component: Home });

const REFERENCE = "www.cloudflare.com\ngithub.com\nexample.com\ntls-v1-0.badssl.com";

function Home() {
  const navigate = useNavigate();
  const [engagement, setEngagement] = useState("External TLS posture");
  const [preparedFor, setPreparedFor] = useState("Internal review");
  const [targets, setTargets] = useState("");
  const [port, setPort] = useState("443");
  const [webPorts, setWebPorts] = useState(false);
  const [extraPorts, setExtraPorts] = useState("");
  const [shelf, setShelf] = useState<ShelfLife>("multi");
  const [attested, setAttested] = useState(false);
  const [pending, setPending] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [recent, setRecent] = useState<Assessment[]>([]);

  useEffect(() => {
    setRecent(loadBriefings());
  }, []);

  async function onSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (!attested) {
      setError("Confirm this is a benign test. The commands are on the Method page.");
      return;
    }
    setPending(true);
    setProgress(null);
    setError(null);
    try {
      const scope = await prepareScope({
        data: { targets, port: Number(port) || 443, webPorts, extraPorts },
      });
      const hosts: HostResult[] = [];
      for (let index = 0; index < scope.drafts.length; index += BATCH_SIZE) {
        const slice = scope.drafts.slice(index, index + BATCH_SIZE);
        setProgress(
          `${Math.min(index + slice.length, scope.drafts.length).toLocaleString("en-US")} of ${scope.drafts.length.toLocaleString("en-US")}`,
        );
        const batch = await probeBatch({ data: { drafts: slice } });
        hosts.push(...batch);
      }
      const assessment = composeAssessment({
        id: crypto.randomUUID(),
        mode: "live",
        engagement,
        preparedFor,
        shelfLife: shelf,
        createdAt: new Date().toISOString(),
        collector: scope.collector,
        attestation: ATTESTATION,
        hosts,
      });
      saveBriefing(assessment);
      await navigate({ to: "/reports/$id", params: { id: assessment.id } });
    } catch (caught) {
      const message = caught instanceof Error ? caught.message : "The assessment did not complete.";
      setError(message.replace(/^Error:\s*/, ""));
    } finally {
      setPending(false);
      setProgress(null);
    }
  }

  return (
    <Shell>
      <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">HNDL</p>
      <h1 className="mt-2 max-w-xl text-4xl leading-tight font-medium">Harvest Now, Decrypt Later</h1>
      <p className="mt-2 text-sm font-medium tracking-wide text-brass">Risk coming.</p>
      <div className="mt-4 max-w-2xl space-y-3 text-muted">
        <p>HNDL identifies post-quantum ciphers and the ciphers that are not.</p>
        <p>
          Deprecate and remove legacy TLS protocols and cryptographic mechanisms, including TLS 1.0, TLS 1.1, 3DES, static RSA key exchange, and CBC-based cipher suites.
        </p>
        <p>
          For TLS 1.3, prioritize post-quantum hybrid key exchange over classical-only groups while retaining classical groups only where required for backward compatibility.
        </p>
        <p>
          Prioritize X25519MLKEM768 as the preferred hybrid key exchange group. Retain SecP384r1MLKEM1024 for environments requiring ML-KEM-1024 and a P-384 classical security component.
        </p>
        <p>
          Apply a consistent TLS security policy across all listeners, ensuring supported protocol versions, cipher suites, and key exchange groups are configured consistently while recognizing that negotiated handshakes may vary depending on client capabilities.
        </p>
        <p>
          What you can rely on is narrower than that policy. On this path, at this time, HNDL reports which suites in its catalog were accepted and whether a named hybrid handshake finished. Harvest Now, Decrypt Later is why that matters: classical key establishment recorded today can be decrypted later. Finding the listeners that still finish on a classical group, and the listeners that still accept TLS 1.0, TLS 1.1, or static RSA, is how a program starts. 3DES is not in this collector’s OpenSSL, so that row stays untested. A finished hybrid is not proof the system is post-quantum. A refused suite is not proof every weak suite is gone.
        </p>
      </div>

      <div className="mt-8 grid items-start gap-6 lg:grid-cols-5">
        <form onSubmit={onSubmit} className="space-y-4 border border-line bg-surface p-4 lg:col-span-3">
          <Field label="Engagement" hint="This becomes the title of the briefing.">
            <input
              value={engagement}
              onChange={(event) => setEngagement(event.target.value)}
              maxLength={120}
              required
              className="min-h-11 w-full border border-line bg-bg px-3 text-ink"
            />
          </Field>
          <Field label="Prepared for">
            <input
              value={preparedFor}
              onChange={(event) => setPreparedFor(event.target.value)}
              maxLength={120}
              className="min-h-11 w-full border border-line bg-bg px-3 text-ink"
            />
          </Field>
          <Field
            label="Targets"
            hint="A hostname, a URL, a public or private address, a subnet, or a range. One per line. This page accepts 256 listeners. The container accepts 4,096. Loopback and cloud-metadata addresses are refused. Web ports multiply that count."
          >
            <textarea
              value={targets}
              onChange={(event) => setTargets(event.target.value)}
              required
              rows={6}
              placeholder={"www.example.com\nhttps://vpn.example.com:8443\n203.0.113.10-203.0.113.14"}
              className="w-full border border-line bg-bg px-3 py-3 text-ink"
            />
          </Field>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setTargets(REFERENCE)}
              className="min-h-11 border border-line px-3 text-sm text-muted"
            >
              Use a public reference set
            </button>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Default port" hint="Used when a target does not name one, and web ports are off.">
              <input
                inputMode="numeric"
                value={port}
                onChange={(event) => setPort(event.target.value)}
                className="min-h-11 w-full border border-line bg-bg px-3 text-ink tabular-nums"
              />
            </Field>
            <Field label="Custom ports" hint="Added on every target. Commas or spaces. Example: 9443, 10443">
              <input
                value={extraPorts}
                onChange={(event) => setExtraPorts(event.target.value)}
                placeholder="9443, 10443"
                className="min-h-11 w-full border border-line bg-bg px-3 text-ink tabular-nums"
              />
            </Field>
          </div>
          <label className="flex items-start gap-3 text-sm">
            <input
              type="checkbox"
              checked={webPorts}
              onChange={(event) => setWebPorts(event.target.checked)}
              className="mt-1 size-4 accent-brass"
            />
            <span>
              Scan web ports on each target: {WEB_PORTS.join(", ")}. A port written on the target, and any custom ports, are included too. A subnet times that list, and the listener cap still applies.
            </span>
          </label>
          <div className="space-y-3">
            <h2 className="text-lg font-medium">What the post-quantum timeline actually means</h2>
            <div className="space-y-2 text-sm text-muted">
              <p>
                NIST IR 8547 establishes the transition away from quantum-vulnerable public-key cryptography under applicable NIST standards and guidelines: deprecated after 2030 and disallowed after 2035. Certain high-value, high-impact, and other high-sensitivity federal systems have earlier migration deadlines.
              </p>
              <p>
                On December 2, 2026, the NSA advised National Security Systems owners, operators, and vendors to immediately accelerate their post-quantum migration.
              </p>
              <p>
                The January 1, 2027 CNSA 2.0 expectation for new National Security System deployments is stated in the CNSA 2.0 FAQ, version 2.2 (October 2026), unless otherwise explicitly noted in applicable profiles. The December 2, 2026 NSA announcement called for accelerated migration. It did not create that date. These requirements apply to National Security Systems, not every commercial TLS listener.
              </p>
              <p>
                This migration addresses Harvest Now, Decrypt Later risk by moving sensitive communications toward quantum-resistant key establishment before a cryptographically relevant quantum computer can break the classical cryptography protecting them.
              </p>
              <p>
                These post-quantum timelines do not excuse cryptography that already violates current security requirements. Deprecated protocols, prohibited cipher suites, and broken algorithms must be addressed independently of the post-quantum migration.
              </p>
            </div>
            <Field label="How long must the data stay secret?">
              <select
                value={shelf}
                onChange={(event) => setShelf(event.target.value as ShelfLife)}
                className="min-h-11 w-full border border-line bg-bg px-3 text-ink"
              >
                <option value="short">Under 12 months — still make the 2027 cut</option>
                <option value="multi">Past 2030 — classical key exchange deprecated (IR 8547)</option>
                <option value="long">Past 2035 — classical key exchange disallowed (IR 8547)</option>
              </select>
            </Field>
          </div>
          <label className="flex items-start gap-3 text-sm">
            <input
              type="checkbox"
              checked={attested}
              onChange={(event) => setAttested(event.target.checked)}
              className="mt-1 size-4 accent-brass"
            />
            <span>
              This is a benign test. HNDL (Harvest Now, Decrypt Later) only opens TLS handshakes. It does not exploit, guess credentials, or change configuration. The commands it runs are on the Method page.
            </span>
          </label>
          {error ? (
            <p role="alert" className="text-sm text-critical">
              {error}
            </p>
          ) : null}
          <button
            type="submit"
            disabled={pending}
            className="min-h-11 bg-brass px-4 py-2 text-sm font-semibold text-brass-ink disabled:opacity-60"
          >
            {pending ? `Collecting ${progress ?? "handshakes"}…` : "Run assessment"}
          </button>
          {pending ? (
            <p className="text-xs text-faint">
              {progress ? `${progress} listeners.` : "Resolving the scope."} Each listener is several handshakes. Leave this page open. A thousand listeners is an estate job — the shell collector is the faster path.
            </p>
          ) : null}
        </form>

        <aside className="space-y-4 lg:col-span-2">
          <div className="border border-line bg-surface p-4">
            <h2 className="text-lg font-medium">What a pass still is not</h2>
            <ul className="mt-3 space-y-2 text-sm text-muted">
              <li>RSA-2048 meets current classical security expectations. It does not provide protection against a sufficiently capable quantum computer.</li>
              <li>TLS 1.0 and TLS 1.1 are formally deprecated and MUST NOT be negotiated. They are not transitional steps toward TLS 1.3.</li>
              <li>3DES, static RSA key exchange, legacy CBC cipher suites, and SHA-1-based signatures are unacceptable for modern security configurations. These are existing cryptographic hygiene issues, not post-quantum migration issues.</li>
              <li>TLS 1.3 is the protocol foundation. X25519MLKEM768 provides hybrid post-quantum key establishment. TLS 1.3 alone does not provide post-quantum protection.</li>
              <li>A hybrid key exchange does not upgrade the certificate signature algorithm. Post-quantum authentication is a separate migration project.</li>
              <li>A finished hybrid is evidence for that handshake. It is not proof the system is post-quantum. SSH and IKE were not tested.</li>
              <li>A suite this catalog did not offer stays untested. “Not selected” is not “gone.”</li>
            </ul>
          </div>
          <div className="border border-line p-4">
            <h2 className="text-lg font-medium">Recent briefings</h2>
            <ul className="mt-3 space-y-2 text-sm">
              {recent.length === 0 ? <li className="text-muted">No live briefing yet.</li> : null}
              {recent.map((item) => (
                <li key={item.id}>
                  <Link to="/reports/$id" params={{ id: item.id }} className="text-ink">
                    {item.engagement}
                  </Link>
                  <span className="block text-xs text-faint">
                    {item.classicalGrade} classical · {item.quantumLabel}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </div>
    </Shell>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="text-sm font-medium">{label}</span>
      {hint ? <span className="mt-1 block text-xs text-faint">{hint}</span> : null}
      <span className="mt-2 block">{children}</span>
    </label>
  );
}
