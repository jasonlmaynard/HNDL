# HNDL (Harvest Now, Decrypt Later) Observer Tool OpenSource
<img width="1920" height="1080" alt="HNDL-Arch" src="https://github.com/user-attachments/assets/5dd9a44e-ebe3-4c03-a1a8-c33ff4a4e61f" />

**Video walkthrough** 
https://youtu.be/gj-fYuElsME

In this video we will use the HNDL observer tool to assess our environment to determine what TLS ciphers are in use and identify what is required to move towards PQC readiness with hybrid key exchange using TLS 1.3 and X25519MLKEM768.

<img width="1792" height="1008" alt="hndl-slide" src="https://github.com/user-attachments/assets/44aaea0f-fe1e-4b89-9dd8-2c7d02886a94" />

**Harvest Now, Decrypt Later.** Risk coming.

An open-source register of classical and post-quantum cryptographic risk.
It observes TLS listeners you are authorized to test, and it writes a
board-ready briefing against the NIST rules that already bind and the
transition dates in NIST IR 8547.

What you can rely on is a path, a moment, and this catalog. The weak suites
HNDL offered were accepted or refused. A named TLS 1.3 hybrid handshake
finished, finished on X25519 instead, or did not. That is evidence for a TLS
key-establishment decision. It is not proof that every weak suite is gone, and
it is not proof that the system is post-quantum. The certificate, SSH, and IKE
are not part of that result.

Harvest Now, Decrypt Later is why the narrower result is still useful. Someone
can record today’s classical key establishment and decrypt it later. A program
starts by finding the listeners that still finish on a classical group, and
the listeners that still accept TLS 1.0, TLS 1.1, 3DES, or static RSA. HNDL
keeps those clocks separate, across a fleet, and shows which hybrid finished
and whether the server preferred it. That sequences the work. It does not
sign the attestation.

Written by **Jason Maynard**. Licensed under the [MIT License](LICENSE).

The license is permission to use, modify, and share this software. It is
not permission to scan a network you do not own or have not been told to test.

## Get it

The file people download is the shell collector. It is one Python file and the
standard library. No install step.

```text
python3 scanner/hndl_assess.py www.example.com
python3 scanner/hndl_assess.py --web-ports --ports 9443,10443 https://vpn.example.com
python3 scanner/hndl_assess.py --json www.example.com > pass-1.json
```

The console is the same checks, with the board pack and the PDF. The container
is a production build, not the development server. The first stage installs
dependencies and compiles the app. The second stage serves that build on port
8080, with Python and CA certificates for the shell collector. Private ranges
are accepted, up to 4,096 listeners. The hosted demonstration does not accept
them.

The download unpacks to a directory named `hndl`. Run the commands below from
inside it.

```text
docker compose up --build
```

Open http://localhost:8888. The container still listens on 8080; 8888 is the
port on your machine, so it does not collide with something already bound
there. Set HNDL_PORT if you want another one. The first build takes a few
minutes. Later starts use the image.

```text
docker compose run --rm --no-deps --entrypoint python3 hndl scanner/hndl_assess.py www.example.com
```

## Updating a scan

Run the same listeners again. Keep the earlier pass. Read the difference.

```text
python3 scanner/hndl_assess.py --prior pass-1.json --json www.example.com > pass-2.json
```

The new report lists improvements and regressions the shell collector can see:
TLS 1.0 or 1.1 gone, TLS 1.3 now accepted, and whether X25519MLKEM768 moved
from absent to supported to preferred. A control that did not move is
unchanged, not fixed. On a live briefing in the console, **Update scan** does
the same for those controls and also for 3DES, static RSA key transport, and
CBC, and it leaves the previous briefing in the browser.

## How it works

HNDL is a configuration observer. It does not attack a service, and it does
not certify one.

1. You give it hostnames, URLs, IPv4 addresses, a subnet, or a range, and you
   state how long the data has to stay secret. Leave it on port 443, or turn on
   web ports (443, 8443, 4443, 9443, 8080, 8000, 8888, 80) and add any custom
   ports. A subnet is multiplied by that port list. The cap is still counted in
   listeners, not names.
2. It drops duplicates and applies the cap **before** it sends a packet.
   Loopback, link-local, multicast, and cloud-metadata addresses are refused.
   Private addresses are refused on the hosted demonstration and accepted on
   the on-network container.
3. For each listener it opens four version-pinned handshakes at once:
   TLS 1.3, TLS 1.2, TLS 1.1, and TLS 1.0. A completed handshake is a yes.
   A clean rejection is a no. A timeout is unknown, which is a coverage gap,
   not a pass.
4. If any pre-1.3 handshake succeeds, it offers two further lists: CBC
   suites and static RSA key transport. Accepted means the server selected
   one of those suites. 3DES is not offered. This OpenSSL build has no 3DES
   cipher, so that row is untested, not a pass.
5. If TLS 1.3 succeeds, Node's OpenSSL 3.5 completes four hybrid handshakes.
   `X25519MLKEM768` (IANA `0x11EC`) is offered alone, then again with an
   X25519 key share offered first. `SecP256r1MLKEM768` (`0x11EB`) and
   `SecP384r1MLKEM1024` (`0x11ED`) are each offered alone. **Preferred** means
   the handshake finished on `X25519MLKEM768` even though the key share was
   X25519. **Supported** means the hybrid-only handshake finished, and the
   X25519 share was still accepted. The `openssl` command is not used.
6. It reads the peer certificate: algorithm, size, signature, name, lifetime,
   and whether **this collector’s** trust store accepts the chain.
7. It scores two clocks. Classical posture is the weakest responding host
   against rules that already bind. Quantum exposure is the worst host against
   IR 8547, scaled by the shelf life you set. The board pack then marks each
   asset red (fix this quarter), orange (PQC program), or blue (sustain).

The name people misread as ECC22215 is **X25519MLKEM768**: X25519 plus
ML-KEM-768 from FIPS 203. It is not a curve called ECC22215.

## The safety claim, and when it is true

A scan from this tool:

- does not send exploits or malware
- does not guess credentials
- does not send application requests
- does not change configuration
- completes the hybrid TLS 1.3 handshakes. It does not run flaw exploits

That is true of this codebase. Confirm it the way you would any collector you
are about to run on a production estate: read `src/lib/crypto/probe.server.ts`
and `scanner/hndl_assess.py`. If a build does something else, the claim does
not travel with the name.

The claim is not “the scan has no effect”:

- The server logs the connections. An intrusion sensor may alert. A rate
  limit may trip.
- Hundreds or thousands of handshakes against one address are a burst of
  load. Tell the owner before you do it, and keep the worker count modest.
- The attestation checkbox is stored. It is not verified. You are responsible
  for authorization.
- Ordinary packets can still be unlawful if the target is not yours to test.

## Accuracy

| Observation | What you can rely on | What you cannot |
|---|---|---|
| Protocol yes/no | A handshake at that exact version completed, or was rejected, on the path this collector reached | Another region, another VIP, another port |
| Negotiated cipher | The suite this stack and that listener agreed | Every suite still compiled into the daemon |
| CBC, RSA key transport, 3DES | Those specific offers were or were not selected | That every weak suite in the registry is disabled |
| Hybrid handshake | A TLS 1.3 handshake finished on the named group, on this path. Preferred means it finished on `X25519MLKEM768` even though the key share was X25519 | That every client will select it, that the certificate is post-quantum, or that the system is |
| Certificate | Fields on the peer certificate, and trust against this machine’s CA store | That a private PKI is “wrong” because this store does not trust it |
| Score | Deterministic from the observations above and the cited NIST documents | A certification, an audit opinion, or a prediction of a date NIST has not published |

A preferred hybrid is a green row, and only that row. TLS 1.3 and AES-GCM are not post-quantum. If the same host still accepts TLS 1.0, TLS 1.1, TLS 1.2, CBC, RSA key transport, or 3DES, those rows say deprecate and remove. Green does not cancel them.

A quiet result is not proof that every weak suite is gone. Unreachable is not
a pass. The December 2026 NSA, ONCD, CISA, and NIST remarks urging a faster
transition are recorded as schedule risk. They are not scored as if a new
timeline had already replaced IR 8547 (final, 27 October 2026). If a briefing
will be cited, open the NIST publication and check the date on the cover.

The [example](/reports) on the reports page is a constructed estate of 100 HTTPS
servers. It is the current assessment until a live scan finishes. It is not a
live capture. IPsec, SSH, and firmware signatures are not in it.

## Scale

Each listener costs on the order of ten connections, with a short timeout on
anything that does not answer.

| Collector | Cap | Private addresses | Use it for |
|---|---|---|---|
| Hosted demonstration | 256 listeners (a /24) | Refused | Public names and small public ranges. Batches of eight, with progress on the page. |
| On-network container | 4,096 listeners (a /20) | Accepted | The subnet you are on and authorized to test. |
| `scanner/hndl_assess.py` | 4,096 listeners, worker pool | Whatever this host can route | Hundreds or thousands, without holding the browser open. |

Anything wider than the cap is refused rather than sampled. A partial sweep
that looks complete is worse than a limit. IPv6 subnets are not expanded.

A thousand listeners is a real job: expect minutes to hours, depending on how
many of them answer and how many time out. The shell collector is the right
tool at that size. The page is the right tool when a person is reading the
briefing as it comes in.

```text
python3 scanner/hndl_assess.py www.example.com vpn.example.com
python3 scanner/hndl_assess.py --workers 16 --shelf long --json 203.0.113.0/22
```

Do not aim a high worker count at a single production VIP.

## Weak ciphers are a current failure

These are not postponed until a quantum computer exists, and a post-quantum
project does not close them:

- TLS 1.0 and TLS 1.1, prohibited by RFC 8996 and SP 800-52 Rev. 2
- 3DES
- Static RSA key transport
- SHA-1 signatures
- RSA shorter than 2,048 bits (SP 800-131A Rev. 2)
- CBC suites, as a downgrade path

RSA-2048 meets the classical floor only. It does not meet the quantum
schedule. IR 8547 deprecates RSA, ECDSA, EdDSA, and elliptic-curve
Diffie-Hellman after 2030 and disallows them after 2035, at every approved
size. RSA-3072 and P-384 are inside that deprecation, not a way around it.
Aim the first cipher cut at the end of 2027 anyway. That year is already
dated: new U.S. national-security purchases must be CNSA 2.0 from 1 January
2027 (CNSSP 15), Canadian departments update Phase 2 plans by 1 April 2027
(Treasury Board SPIN), and NIST finishes its own pilot by 31 December 2027
(EO 14412). Those dates do not replace 2030 and 2035. NIST has not published
the tighter timeline it mentioned on 3 December 2026.

A website is tested with TLS on TCP: version-pinned handshakes, then the
CBC and static-RSA lists, then completed TLS 1.3 handshakes for the hybrid
groups, including SecP384r1MLKEM1024. 3DES is not offered by this OpenSSL,
so it is untested, not a pass. openssl is not used. The assessment stores
those calls under the host. IKE, SSH, firmware signatures, and code signing
are not tested. A finished hybrid is not a post-quantum system. A suite this
catalog did not offer stays untested.

## The journey

Do this in order. Skipping ahead leaves a current failure in place and calls
it a future project.

1. **Disable TLS 1.0 and TLS 1.1.** TLS 1.1 is not a stepping stone. Hybrid
   ML-KEM groups do not exist there.
2. **Remove 3DES, static RSA, SHA-1, short RSA, and CBC.** These fail rules
   that already bind.
3. **Move the listener to TLS 1.3.** Keep TLS 1.2 with ECDHE and an AEAD only
   where a named client still requires it. TLS 1.2 can be classically
   acceptable. It cannot negotiate `X25519MLKEM768`.
4. **Prefer X25519MLKEM768.** Offering the group and still selecting X25519
   is support, not preference. Prefer that group. Do not remove it. Confirm
   with a second pass of this tool, not with a vendor slide. This is the
   hybrid current browsers negotiate. It is not a “web” cipher as opposed to
   a Cisco cipher.
5. **Treat the certificate as a second project.** Hybrid key establishment
   does not upgrade an RSA or ECDSA signature. ML-DSA is FIPS 204. SLH-DSA
   is FIPS 205. Do not brief “PQC complete” while the chain is classical.
6. **If the system is a national-security system,** plan ML-KEM-1024
   (`SecP384r1MLKEM1024`). The collector already offers that group to every
   listener. A public website is not failed for negotiating ML-KEM-768.

## Where you still have to investigate

HNDL will not do this work for you:

- IKE, IPsec, SSH, firmware signatures, and code signing. The NSA advisory of 2 December 2026 says to inventory them. This collector does not test them.
- Other ports, other data centers, and the listener a specific client reaches
- Inspection devices that terminate TLS and open a second session
- Which real clients still require TLS 1.2
- Patch level. A modern suite on an unpatched daemon is a different finding
- Whether the implementation is a validated cryptographic module
- How long the data must stay secret. That is an input, not an observation
- The exception a board is willing to sign. The pack prioritizes. It does not approve it

## Standards the score cites

- NIST SP 800-52 Rev. 2 and SP 800-131A Rev. 2
- RFC 8996
- FIPS 203, FIPS 204, FIPS 205
- NIST IR 8547, finalized 27 October 2026
- Schedule risk from the 2–3 December 2026 NSA, ONCD, CISA, and NIST remarks,
  which are not treated as a published replacement for the IR 8547 dates

## What this is not

Not a penetration test. Not continuous monitoring. Not a CMVP, CAVP, FedRAMP,
PCI, or IRAP attestation. Not SSL Labs and not testssl.sh. Not a grade of
“PQC OK.” Not legal advice. Results are a point in time, from the collector
that ran the pass.
