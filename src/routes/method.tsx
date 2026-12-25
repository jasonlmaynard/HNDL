import { createFileRoute } from "@tanstack/react-router";
import { Shell } from "@/components/shell";
import { METHOD_COMMANDS } from "@/lib/crypto/commands";

export const Route = createFileRoute("/method")({ component: Method });

function Method() {
  return (
    <Shell>
      <p className="text-xs font-medium tracking-[0.16em] text-brass uppercase">Method</p>
      <h1 className="mt-2 max-w-2xl text-4xl font-medium">How a finding is earned</h1>
      <div className="mt-6 max-w-3xl space-y-4 text-sm text-ink">
        <p className="text-base text-muted">
          HNDL — Harvest Now, Decrypt Later — is a configuration observer, written by Jason Maynard and licensed under MIT. Risk coming. It connects, records what the listener agrees to, and compares that with the rules cited on this page. It does not attack the service and it does not certify it.
        </p>

        <h2 className="pt-4 text-2xl font-medium">What you can rely on</h2>
        <p>
          On this path, at this time, the briefing reports what this catalog could conclude. A weak suite was accepted, refused, or left unknown when the collector could not finish the handshake. A hybrid probe that finishes is support on this path. An explicit handshake rejection means that group was not accepted. A timeout or a transport failure is unknown, not proof the group is unsupported. It is not proof that every weak suite is gone, and it is not proof that the system is post-quantum. SSH and IKE are not part of that result.
        </p>
        <p>
          A suite that was not offered stays untested. Do not read “not selected” as “gone.” Another address, another port, or a client this collector did not imitate can still negotiate a suite that was never sent.
        </p>

        <h2 className="pt-4 text-2xl font-medium">Why this helps a PQC program</h2>
        <p>
          Harvest Now, Decrypt Later is the risk that someone records today’s classical key establishment and decrypts it after a cryptographically relevant quantum computer exists. The outcome available today is hybrid key establishment. A session that finishes on X25519MLKEM768, or on SecP384r1MLKEM1024, is HNDL mitigated for that session. Call that hybrid key establishment. Do not call the listener PQC ready, and do not call SecP384r1MLKEM1024 CNSA 2.0 compliance. Mainstream publicly trusted WebPKI authentication remains predominantly classical. A classical certificate does not cancel a session that selected the hybrid, and it does not, by itself, reveal that session’s secret. The same port can still finish TLS 1.2, a static-RSA key-transport suite, or plain X25519, and those sessions are not covered.
        </p>
        <p>
          That is enough to sequence the work: remove what already fails, turn on TLS 1.3, and select X25519MLKEM768. Retain SecP384r1MLKEM1024 where an applicable profile explicitly requires that RFC 10024 hybrid. Its presence is not proof of CNSA 2.0 compliance. It is not enough to tell a board the whole system is post-quantum, or to disable a suite before the clients that still need it are named.
        </p>

        <h2 className="pt-4 text-2xl font-medium">What a scan actually does</h2>
        <ol className="list-decimal space-y-3 pl-5 text-muted">
          <li>
            <strong className="text-ink">Reads the scope.</strong> Hostnames, URLs, IP addresses, IPv4 subnets, and ranges. The host is lower-cased and duplicates of the same host and port are removed. The listener cap is enforced before any name is resolved and before any connection is opened.
          </li>
          <li>
            <strong className="text-ink">Resolves each name on this collector.</strong> It uses this collector’s DNS resolver and pins one eligible address. It does not test every address the name returns. Public addresses and private addresses are eligible on this build. Loopback, link-local, multicast, and cloud-metadata addresses are refused. The collector does not check that you are authorized to test the address.
          </li>
          <li>
            <strong className="text-ink">Tests four TLS versions, each in its own handshake.</strong> TLS 1.3, TLS 1.2, TLS 1.1, and TLS 1.0. A completed handshake is supported. A <a className="underline" href="https://www.rfc-editor.org/rfc/rfc8446#section-6.2">protocol_version</a> alert is unsupported. A generic handshake_failure does not say which parameter failed, so it is unknown. A timeout or a transport failure is unknown. Unknown is a coverage gap, not a pass.
          </li>
          <li>
            <strong className="text-ink">Tests legacy cryptography only if a pre-TLS 1.3 handshake succeeded.</strong> Two further probes offer a CBC list and a static-RSA key-transport list. Accepted means the server selected a suite from that list. A generic failure is unknown, not a refusal. The lists overlap: a CBC suite can also be static RSA. This collector does not offer a 3DES TLS cipher suite. 3DES is untested, not a pass. <a className="underline" href="https://csrc.nist.gov/pubs/sp/800/52/r2/final">NIST SP 800-52 Rev. 2</a> no longer allows 3DES cipher suites.
          </li>
          <li>
            <strong className="text-ink">Completes the TLS 1.3 hybrid handshakes when TLS 1.3 succeeded.</strong> Node’s OpenSSL sends the real key share and finishes the handshake. <a className="underline" href="https://www.rfc-editor.org/rfc/rfc10024">RFC 10024</a> defines X25519MLKEM768 (0x11EC, 1,216-byte share), SecP256r1MLKEM768 (0x11EB, 1,249-byte share), and SecP384r1MLKEM1024 (0x11ED, 1,665-byte share). All three are sent. Only X25519MLKEM768 is marked Recommended, and that is the group to select for general clients. SecP384r1MLKEM1024 is the larger parameter, ML-KEM-1024 with P-384. If that handshake finishes, it is recorded. It is above the recommended group, and it is worth keeping. It is not, by itself, CNSA 2.0 compliance. A finished hybrid-only handshake is support. Hybrid selected means the mixed handshake, whose key share was X25519, finished on X25519MLKEM768. Hybrid supported means that mixed handshake finished on X25519. If the hybrid-only handshake finishes and the mixed probe does not, support is recorded and selection is not measured. A handshake_failure on a single-group offer is not established. The row is empty, the same as TLS 1.1. A timeout or a dropped connection stays not measured. If TLS 1.3 itself did not complete, these probes are not sent. The openssl command is not used. Standalone ML-KEM-1024 (0x0202) is not tested.
          </li>
          <li>
            <strong className="text-ink">Reads the certificate the peer presented.</strong> Public-key algorithm, key size, signature algorithm, subject, subject alternative names, validity, and whether this collector’s trust store accepts the chain. A private PKI can fail that trust check and still be intentional.
          </li>
          <li>
            <strong className="text-ink">Scores what it observed.</strong> Classical failures include TLS 1.0, TLS 1.1, and a static-RSA key-transport suite when that list is selected. An ECDHE suite that uses an RSA certificate is not that finding. TLS 1.2 finite-field DHE is a failure when DHE-RSA-AES128-GCM-SHA256 (0x009E) or DHE-RSA-AES256-GCM-SHA384 (0x009F) is selected. Those are the only two ephemeral DHE suites in the catalog. Other FFDHE suites, non-ephemeral finite-field DH, and TLS 1.3 FFDHE groups are not tested. <a className="underline" href="https://www.rfc-editor.org/rfc/rfc10015">RFC 10015</a> is about TLS 1.2 cipher suites. CBC is legacy. 3DES is not scored, because it was not offered. The HNDL result follows the negotiated key establishment. A classical certificate is an authentication fact, not an HNDL confidentiality finding. A hybrid row left unknown is not scored as unsupported.
          </li>
        </ol>

        <h2 className="pt-4 text-2xl font-medium">Commands a website assessment runs</h2>
        <p>
          These are the calls. The assessment stores the same lines with the address it pinned and the name it sent as SNI. The CBC and static-RSA connects run when TLS 1.2 or older completed, and the suite catalog runs at the highest of those versions. There is no 3DES connect. The four hybrid handshakes run only if TLS 1.3 completed. They are not skipped for a listener that completed TLS 1.3. The per-suite TLS 1.3 hellos run only if TLS 1.3 completed, and those still use an X25519 share so they can name the suite. They are not the hybrid result. The openssl command is not invoked.
        </p>
        <pre className="overflow-x-auto border border-line bg-surface px-3 py-3 text-xs leading-relaxed text-ink">{METHOD_COMMANDS.join("\n")}</pre>
        <p>
          <strong className="text-ink">Hybrid selected</strong> means the handshake whose key share was X25519 (0x001D), while X25519MLKEM768 was also listed, finished on the hybrid. Node completes the HelloRetryRequest and the ML-KEM exchange. That is a finished handshake, not only a request. It describes this ClientHello, not every client the server will ever see.
        </p>
        <p>
          <strong className="text-ink">Hybrid supported</strong> means the hybrid-only handshake finished, and the mixed handshake that offered an X25519 share finished on X25519. <strong className="text-ink">Selection not measured</strong> means the hybrid-only handshake finished and the mixed probe did not. That is support without a selection result. A completed X25519 handshake is classical key establishment, not HNDL mitigation.
        </p>
        <p>
          SecP256r1MLKEM768 and SecP384r1MLKEM1024 are tested on every listener that completes TLS 1.3. Each is offered alone, with its hybrid key share, and the handshake must finish. Established means that handshake completed on the named group. Not established means the handshake completed and finished on another group. Not measured means the probe did not finish, which is unknown, not a refusal. SecP384r1MLKEM1024 is ML-KEM-1024 with P-384, above the recommended X25519MLKEM768 parameter. SecP256r1MLKEM768 is the same ML-KEM-768 size on P-256. It is not above the recommended group. RFC 10024 marks only X25519MLKEM768 Recommended. Neither row is a FIPS 140 result, and neither is CNSA 2.0 compliance.
        </p>
        <p>
          IKE, IPsec, SSH, firmware signatures, and code signing are not tested. They are not in the example. A VPN name reached on a TCP port is scored as TLS, and only as TLS.
        </p>

        <h2 className="pt-4 text-2xl font-medium">The safety claim, and when it is true</h2>
        <p>
          These are the operations this collector performs. It does not send an exploit, guess credentials, send an application request, or change configuration. ALPN is advertised. No HTTP request is sent. Hybrid probes are complete TLS 1.3 handshakes, not exploit checks. The assessment does not request application data. It records handshake observations and certificate information.
        </p>
        <p>
          It is not a claim that the scan is invisible, or that it is lawful wherever you aim it. The server may log the connections. An intrusion sensor may alert. A rate limit may trip. Many handshakes against one address are a burst of load, and the owner should know it is coming. The confirmation on the Assess page is your statement. HNDL stores it and does not check that you are allowed to test the target.
        </p>

        <h2 className="pt-4 text-2xl font-medium">What is accurate, and what is not</h2>
        <p>
          A “yes” is a completed handshake on this path. A “no” on a protocol version is a protocol_version alert, not a generic failure. A “yes” on CBC or static-RSA key transport means that list was selected. A generic handshake failure is unknown. 3DES was not offered. None of these is proof that every weak suite is gone. A timeout, or a handshake_failure on a hybrid probe, leaves that row unknown. It is not recorded as unsupported.
        </p>
        <p>
          Certificate fields are read from the peer certificate. Trust is the CA set loaded by this Node.js process. That set depends on the Node.js build, runtime flags, and environment, not a single system store. A private PKI can fail that check and still be intentional. A finished hybrid handshake is evidence this process and that listener completed the group. It is not a FIPS validation, and it is not what every client will negotiate.
        </p>
        <p>
          The score follows from those observations, the shelf life you set, and the rules in this program. It is a way to prioritize. It is not a certification, not continuous monitoring, and not what a client in another region, behind another load balancer, or on another port would see. The example is 100 fictional HTTPS listeners, so a board can see the shape of a TLS decision. It is not a capture, and it is not the Ciphers page.
        </p>

        <h2 className="pt-4 text-2xl font-medium">The journey</h2>
        <p>Do these in order. Skipping ahead leaves a current failure in place and calls it a future project.</p>
        <ol className="list-decimal space-y-2 pl-5 text-muted">
          <li>
            <strong className="text-ink">Disable TLS 1.0 and TLS 1.1.</strong> RFC 8996 deprecates both and says they MUST NOT be negotiated. They are not transitional steps toward TLS 1.3, and they cannot negotiate a hybrid ML-KEM group.
          </li>
          <li>
            <strong className="text-ink">Treat these as current hygiene, not as the post-quantum project.</strong> 3DES TLS cipher suites are no longer allowed under NIST SP 800-52 Rev. 2. This collector does not offer one, so a blank is untested, not compliant. RFC 10015 (July 2026) says clients MUST NOT offer, and servers MUST NOT select, TLS 1.2 static-RSA key-transport suites or TLS 1.2 finite-field Diffie-Hellman cipher suites, ephemeral or not. Static ECDH cipher suites are discouraged, not prohibited. SHA-1 is not acceptable for new digital-signature generation under SP 800-131A Rev. 2, except where a NIST protocol profile still allows it. RSA keys below 2048 bits do not meet the current minimum for new signature generation. NIST treats some smaller keys as acceptable for legacy signature verification. That exception does not make them suitable for new use. CBC is legacy. Remove it after the clients that still need it are named.
          </li>
          <li>
            <strong className="text-ink">Move the listener to TLS 1.3.</strong> Keep TLS 1.2 with ECDHE and an AEAD only where a named client still requires it. TLS 1.2 can still be classically acceptable. It cannot negotiate the hybrid groups in RFC 10024. Those groups are TLS 1.3.
          </li>
          <li>
            <strong className="text-ink">Select X25519MLKEM768</strong> (0x11EC): X25519 plus ML-KEM-768, the group RFC 10024 marks Recommended. Hybrid supported means the hybrid-only handshake completed and the server still accepts an X25519 share. Make the server select the hybrid. Do not remove it. That is the Harvest Now, Decrypt Later outcome available today.
          </li>
          <li>
            <strong className="text-ink">Leave the certificate where the public web is.</strong> Mainstream publicly trusted WebPKI authentication remains predominantly classical. Hybrid key establishment does not make that signature post-quantum, and it does not have to. A classical certificate is the authentication available today. Do not score it as a miss against the HNDL outcome. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are a later project.
          </li>
          <li>
            <strong className="text-ink">Where a profile explicitly requires SecP384r1MLKEM1024,</strong> retain and test that RFC 10024 group (0x11ED). Do not treat its presence as CNSA 2.0 compliance. CNSA 2.0 compliance depends on the applicable NSA-approved profile. The current <a className="underline" href="https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/">CNSA TLS profile draft</a> specifies standalone ML-KEM-1024 (0x0202), which this collector does not test. The October 2026 CNSA 2.0 FAQ says a hybrid counts only when NSA has specifically identified it. X25519MLKEM768 remains the hybrid to select for general TLS clients. This collector does not assess CNSA 2.0 TLS profile compliance.
          </li>
        </ol>

        <h2 className="pt-4 text-2xl font-medium">One test. Post-quantum, and what is not</h2>
        <p>
          Every listener that completes TLS 1.3 receives the same three hybrid handshakes. A listener that does not complete TLS 1.3 is untested for those groups, not a hybrid failure. <strong className="text-ink">X25519MLKEM768</strong> (0x11EC) is the Recommended group. <strong className="text-ink">SecP384r1MLKEM1024</strong> (0x11ED) is ML-KEM-1024 with P-384. A finished 0x11ED handshake is above that recommended parameter, and the row says so. Keep it. It is not CNSA 2.0 compliance, and it is not standalone ML-KEM-1024 (0x0202). A listener is not failed for completing ML-KEM-768. A classical group the server still finishes on is a reason to select the hybrid, not a reason to delete it.
        </p>

        <h2 className="pt-4 text-2xl font-medium">Two clocks, not one score</h2>
        <p>
          Classical observations use <a className="underline" href="https://csrc.nist.gov/pubs/sp/800/52/r2/final">SP 800-52 Rev. 2</a>, <a className="underline" href="https://csrc.nist.gov/pubs/sp/800/131/a/r2/final">SP 800-131A Rev. 2</a>, and <a className="underline" href="https://www.rfc-editor.org/rfc/rfc8996">RFC 8996</a>. RSA-2048 meets the current minimum for new signature generation. In TLS 1.3, and in TLS 1.2 ECDHE, that key authenticates. It does not establish the session secret. A later quantum break of the certificate is an authentication problem. It does not, by itself, decrypt a recorded hybrid session. Static-RSA key transport is the key-establishment failure, and that is what the HNDL result uses. The certificate is a separate authentication migration. It is not scored as today’s size-floor failure.
        </p>
        <p>
          <a className="underline" href="https://csrc.nist.gov/pubs/ir/8547/final">NIST IR 8547</a>, finalized 27 October 2026, deprecates quantum-vulnerable signatures (RSA, ECDSA, EdDSA) and key establishment (RSA, finite-field DH and MQV, elliptic-curve DH and MQV) after 2030 and disallows them after 2035. A larger key does not leave that transition. P-256 is in those tables. X25519 is quantum-vulnerable ECDH, and IR 8547 does not name it. Those are policy dates, not a forecast of a cryptographically relevant quantum computer, and they are not a deadline for every organization. For federal high-value assets and high-impact systems, EO 14412 sets post-quantum key establishment by 31 December 2030 and quantum-resistant signatures by 31 December 2031. OMB M-26-15 requires federal agencies to support TLS 1.3 no later than 2 January 2030. Those are federal requirements, not rules for every commercial listener. End of 2027 is this program's first cut. It is not a universal commercial deadline. RFC 10024’s FIPS-compliance discussion says the certified half differs by group. For X25519MLKEM768, the ML-KEM implementation must be certified. For SecP256r1MLKEM768 and SecP384r1MLKEM1024, the ECDHE implementation must be certified, and that discussion does not require a certified ML-KEM half. Certifying one component does not validate the deployment. This scan does not check module validation. A TLS 1.2-only listener is not hybrid-ready, because those handshakes never run.
        </p>
        <p>
          On December 2, 2026, the NSA advised National Security Systems owners, operators, and vendors to accelerate migration. The 1 January 2027 expectation for new NSS deployments is in the CNSA 2.0 FAQ, version 2.2 (October 2026), unless a profile says otherwise. That announcement did not create the date. It applies to those systems, not to every commercial TLS listener. Neither date moves IR 8547’s 2030 and 2035.
        </p>
        <p>
          Harvest Now, Decrypt Later matters when the data must stay secret until a cryptographically relevant quantum computer could break the classical key establishment used today. HNDL cannot see that lifetime. You set it. On the findings list, a TLS 1.3 listener with no hybrid group is moderate under twelve months, high for a multi-year lifetime (the default), and critical when confidentiality must hold past 2035. The red, orange, and blue board color does not change with that choice.
        </p>

        <h2 className="pt-4 text-2xl font-medium">Update scans</h2>
        <p>
          A later pass does not replace the earlier one. On a live briefing, Update scan reopens the same listeners and writes a new briefing that names what improved and what regressed: TLS 1.0 and 1.1 dropping off, TLS 1.3 appearing, static-RSA key-transport suites and CBC no longer selected, and whether X25519MLKEM768 moved from untested or absent to supported to selected. The shell collector’s <span className="text-ink">--prior</span> flag does the protocol and hybrid half of that against a saved JSON pass. It does not re-offer the CBC or static-RSA lists. A control that did not change is not a fix, and a fix on this path is not a fix on every path. 3DES is not one of those controls.
        </p>

        <h2 className="pt-4 text-2xl font-medium">Scale, and the wall</h2>
        <p>
          A listener is several handshakes. One that answers both TLS 1.2 and TLS 1.3 is often a few dozen connections, not one. The command list above is the set. Lines after the four version checks run only when an earlier handshake succeeded. Public and private addresses are both in scope. This page accepts 256 listeners, in batches of eight, and shows progress. The container accepts up to 4,096 listeners, a /20. Wider than that is refused rather than sampled. Loopback, link-local, and cloud-metadata addresses are refused on every build.
        </p>
        <p>
          Thousands belong on a collector you run yourself. It accepts the same public and private addresses, up to 4,096 listeners, a /20. Wider than that is refused rather than sampled, because a partial sweep that looks complete is worse than a cap. The shell collector, <span className="text-ink">scanner/hndl_assess.py</span>, asks the same questions with a worker pool and is the practical path once the list is large enough that a browser session is the wrong place to hold it. Unreachable hosts stay in the report as coverage gaps. They are not dropped, and they are not a pass.
        </p>
        <p>
          IPv6 subnets are not expanded. Split-horizon DNS, geographic anycast, and a load balancer with two policies will not agree with a single vantage point. Repeat the pass from the network your users actually use.
        </p>

        <h2 className="pt-4 text-2xl font-medium">What this is not</h2>
        <p>
          HNDL is not SSL Labs and it is not testssl.sh. Those tools cover more of the TLS configuration, and both can be run across many hosts. HNDL keeps a shorter catalog and records whether a named hybrid handshake finished. Calling a host PQC ready, or CNSA 2.0 compliant, from one hybrid name would overstate the result. Node.js 22.20.0 introduced OpenSSL 3.5.2 in official builds. Later Node.js 22 releases can include a newer OpenSSL 3.5.x, and a third-party build can differ. Node.js 22.24.0, released 9 December 2026, uses OpenSSL 3.5.10. Each briefing records the Node.js and OpenSSL versions of the process that ran it. HNDL uses the groups that process accepts, not the system openssl command. TLS 1.2 finite-field DHE is a current failure when DHE-RSA-AES128-GCM-SHA256 (0x009E) or DHE-RSA-AES256-GCM-SHA384 (0x009F) is selected. Other ephemeral FFDHE suites are not inventoried. Non-ephemeral finite-field DH, and TLS 1.3 FFDHE groups, are not in the catalog. Static ECDH is not inventoried.
        </p>
        <p>
          It records the signature algorithm on the peer certificate, including ML-DSA when that OID is present. A classical chain is not post-quantum authentication. It does not test STARTTLS, IKE, or SSH. Its TLS 1.2 catalog is a fixed list, not every suite in the registry. A “no” on CBC or static RSA means those offers were not selected. 3DES was not offered. It does not mean every weak suite is gone.
        </p>
        <p>
          Use the result to see where a fleet is already broken, and where hybrid key establishment finishes or does not. Before you disable a suite, confirm the host with a client your users actually run. Before you brief a system as post-quantum, the certificate, SSH, and IKE are still open.
        </p>
        <h2 className="pt-4 text-2xl font-medium">Where the tool stops and a person starts</h2>
        <ul className="list-disc space-y-2 pl-5 text-muted">
          <li>IKE, IPsec, SSH, firmware signatures, and code signing. The 2 December 2026 NSA advisory tells owners to inventory those. This collector does not. The key-exchange tests it can run are the TLS groups in the command list, including SecP384r1MLKEM1024.</li>
          <li>Other ports, other data centers, and the listener a specific client actually reaches.</li>
          <li>Inspection devices that terminate TLS and open a second session.</li>
          <li>Which real clients still require TLS 1.2. The tool can tell you the server allows it. It cannot tell you who breaks if you turn it off.</li>
          <li>Patch level. A modern suite on an unpatched daemon is a different finding.</li>
          <li>Whether the module is FIPS-validated. A negotiated group name is not a CMVP certificate.</li>
          <li>How long the data must stay secret. That is an input, not an observation.</li>
          <li>Board language still needs an owner. The pack prioritizes. It does not approve the exception.</li>
        </ul>

        <h2 className="pt-4 text-2xl font-medium">Documents</h2>
        <ul className="list-disc space-y-1 pl-5 text-muted">
          <li><a className="underline" href="https://www.rfc-editor.org/rfc/rfc10024">RFC 10024</a>, the three hybrid groups.</li>
          <li><a className="underline" href="https://www.rfc-editor.org/rfc/rfc10015">RFC 10015</a>, TLS 1.2 static RSA and finite-field DH.</li>
          <li><a className="underline" href="https://www.rfc-editor.org/rfc/rfc8996">RFC 8996</a>, TLS 1.0 and TLS 1.1.</li>
          <li><a className="underline" href="https://www.rfc-editor.org/rfc/rfc8446#section-6.2">RFC 8446, alerts</a>.</li>
          <li><a className="underline" href="https://csrc.nist.gov/pubs/ir/8547/final">NIST IR 8547</a>, <a className="underline" href="https://csrc.nist.gov/pubs/sp/800/52/r2/final">SP 800-52 Rev. 2</a>, <a className="underline" href="https://csrc.nist.gov/pubs/sp/800/131/a/r2/final">SP 800-131A Rev. 2</a>.</li>
          <li><a className="underline" href="https://csrc.nist.gov/pubs/fips/203/final">FIPS 203</a>, <a className="underline" href="https://csrc.nist.gov/pubs/fips/204/final">FIPS 204</a>, <a className="underline" href="https://csrc.nist.gov/pubs/fips/205/final">FIPS 205</a>.</li>
          <li><a className="underline" href="https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf">CNSA 2.0 FAQ</a>, version 2.2, October 2026.</li>
          <li><a className="underline" href="https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/">CNSA 2.0 TLS profile draft</a>. Not an RFC. It specifies ML-KEM-1024 (0x0202).</li>
          <li><a className="underline" href="https://nodejs.org/en/blog/release/v22.20.0">Node.js 22.20.0</a> and <a className="underline" href="https://nodejs.org/en/blog/release/v22.24.0">Node.js 22.24.0</a>.</li>
        </ul>

        <h2 className="pt-4 text-2xl font-medium">Disclaimers</h2>
        <ul className="list-disc space-y-2 pl-5 text-muted">
          <li>Use it only on systems you own or are explicitly permitted to test. That obligation is yours. This is not legal advice.</li>
          <li>Results are a point in time, from this collector.</li>
          <li>This is not a CMVP, CAVP, FedRAMP, PCI, IRAP, or any other attestation.</li>
          <li>No exploit traffic is sent. No credentials are guessed. The assessment does not request application data. It records handshake observations and certificate information.</li>
          <li>HNDL is open source, MIT License, copyright Jason Maynard. The license is permission to use, modify, and share the software. It is not permission to scan someone else’s network.</li>
        </ul>
      </div>
    </Shell>
  );
}
