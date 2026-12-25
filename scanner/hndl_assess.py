#!/usr/bin/env python3
"""HNDL collector — TLS, certificate and hybrid PQC observation.

Same questions the web briefing asks, from a shell. The hybrid handshakes
call Node, because Python's OpenSSL here cannot finish ML-KEM.
Point it only at hosts you are authorized to test. A scan is handshakes,
not exploits. See README.md for what that claim does and does not cover.

    python3 scanner/hndl_assess.py www.example.com github.com
    python3 scanner/hndl_assess.py --workers 16 --shelf long --json 203.0.113.0/22
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import subprocess
import sys
import warnings
from pathlib import Path
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network

warnings.filterwarnings("ignore", category=DeprecationWarning)

HRR = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
MAX_HOSTS = 4096
WEB_PORTS = (443, 8443, 4443, 9443, 8080, 8000, 8888, 80)
TLS13_SUITES = (
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
)
TLS12_SUITES = (
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-SHA256",
    "ECDHE-RSA-AES128-SHA256",
    "ECDHE-ECDSA-AES256-SHA384",
    "ECDHE-RSA-AES256-SHA384",
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-ECDSA-AES256-SHA",
    "ECDHE-RSA-AES256-SHA",
    "AES128-GCM-SHA256",
    "AES256-GCM-SHA384",
    "AES128-SHA",
    "AES256-SHA",
)

GROUP = {
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x001D: "X25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
}


def u8(n: int) -> bytes:
    return bytes([n & 0xFF])


def u16(n: int) -> bytes:
    return n.to_bytes(2, "big")


def u24(n: int) -> bytes:
    return n.to_bytes(3, "big")


def ext(etype: int, data: bytes) -> bytes:
    return u16(etype) + u16(len(data)) + data


def client_hello(host: str, groups: list[int], shares: list[tuple[int, bytes]], cipher_ids: list[int] | None = None) -> bytes:
    import os

    random = os.urandom(32)
    session = os.urandom(32)
    ids = cipher_ids or (0x1301, 0x1302, 0x1303, 0xC02F, 0xC02B, 0xCCA8, 0xCCA9)
    ciphers = b"".join(u16(c) for c in ids)
    name = host.encode()
    sni = u16(len(name) + 3) + u8(0) + u16(len(name)) + name
    gbytes = b"".join(u16(g) for g in groups)
    sigs = b"".join(u16(s) for s in (0x0403, 0x0503, 0x0804, 0x0401, 0x0807))
    versions = b"".join(u16(v) for v in (0x0304, 0x0303))
    share = b"".join(u16(g) + u16(len(k)) + k for g, k in shares)
    parts = [
        ext(0x0000, sni),
        ext(0x000A, u16(len(gbytes)) + gbytes),
        ext(0x000D, u16(len(sigs)) + sigs),
        ext(0x002B, u8(len(versions)) + versions),
        ext(0x0033, u16(len(share)) + share),
        ext(0x002D, bytes([1, 1])),
    ]
    extensions = b"".join(parts)
    body = b"".join(
        [
            u16(0x0303),
            random,
            u8(len(session)),
            session,
            u16(len(ciphers)),
            ciphers,
            u8(1),
            u8(0),
            u16(len(extensions)),
            extensions,
        ]
    )
    handshake = u8(1) + u24(len(body)) + body
    return u8(0x16) + u16(0x0301) + u16(len(handshake)) + handshake


def parse_server(buf: bytes) -> dict | None:
    if len(buf) < 5:
        return None
    ctype, length = buf[0], int.from_bytes(buf[3:5], "big")
    if len(buf) < 5 + length:
        return None
    rec = buf[5 : 5 + length]
    if ctype == 0x15:
        return {"alert": rec[1] if len(rec) > 1 else 0}
    if ctype != 0x16 or len(rec) < 4 or rec[0] != 2:
        return {"alert": None}
    body = rec[4:]
    if len(body) < 40:
        return None
    random = body[2:34]
    p = 34
    sid = body[p]
    p += 1 + sid
    if p + 3 > len(body):
        return None
    cipher = int.from_bytes(body[p : p + 2], "big")
    p += 2
    p += 1
    group = None
    if p + 2 <= len(body):
        elen = int.from_bytes(body[p : p + 2], "big")
        p += 2
        end = min(len(body), p + elen)
        while p + 4 <= end:
            et = int.from_bytes(body[p : p + 2], "big")
            p += 2
            ln = int.from_bytes(body[p : p + 2], "big")
            p += 2
            data = body[p : p + ln]
            p += ln
            if et == 0x0033 and len(data) >= 2:
                group = int.from_bytes(data[:2], "big")
    return {"alert": None, "hrr": random == HRR, "group": group, "cipher": cipher}


def raw_hello(ip: str, port: int, host: str, groups: list[int], shares: list[tuple[int, bytes]], cipher_ids: list[int] | None = None) -> dict:
    payload = client_hello(host, groups, shares, cipher_ids)
    try:
        with socket.create_connection((ip, port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(payload)
            buf = b""
            while True:
                try:
                    chunk = sock.recv(8192)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                parsed = parse_server(buf)
                if parsed:
                    return parsed
    except OSError as exc:
        return {"error": str(exc)}
    return {"error": "no server hello"}


def tls_attempt(ip: str, port: int, host: str, minimum, maximum, ciphers: str | None = None) -> dict:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = minimum
    ctx.maximum_version = maximum
    try:
        ctx.set_ciphers(ciphers or "DEFAULT")
    except ssl.SSLError:
        pass
    try:
        with socket.create_connection((ip, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert(True)
                cipher = tls.cipher()
                return {
                    "ok": True,
                    "version": tls.version(),
                    "cipher": cipher[0] if cipher else None,
                    "cert_der": cert,
                }
    except ssl.SSLError:
        return {"ok": False, "refused": True}
    except OSError as exc:
        return {"ok": False, "refused": False, "error": str(exc)}


def cert_facts(der: bytes | None, host: str) -> dict | None:
    if not der:
        return None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        parsed = ssl._ssl._test_decode_cert  # type: ignore[attr-defined]
    except Exception:
        parsed = None
    text = {}
    if parsed:
        try:
            # Not a public API. Fall through to a readable dump from the peer cert
            # collected a second way below.
            text = {}
        except Exception:
            text = {}
    return {"present": True, "der_len": len(der), "pem_head": pem.splitlines()[0] if der else ""}


def version_flag(result: dict) -> str:
    if result.get("ok"):
        return "yes"
    if result.get("refused"):
        return "no"
    return "unknown"


def expand(token: str) -> list[str]:
    if "/" in token and token.count("/") == 1 and token[0].isdigit():
        net = ip_network(token, strict=False)
        hosts = [str(ip) for ip in net]
        if len(hosts) > MAX_HOSTS:
            raise SystemExit(f"{token} is {len(hosts)} addresses. Cap is {MAX_HOSTS} (a /20). Split anything wider.")
        return hosts
    if "-" in token and token[0].isdigit():
        left, right = token.split("-", 1)
        try:
            start, end = ip_address(left), ip_address(right)
        except ValueError:
            return [token]
        if int(end) < int(start):
            raise SystemExit(f"Bad range {token}")
        width = int(end) - int(start) + 1
        if width > MAX_HOSTS:
            raise SystemExit(f"{token} is {width} addresses. Cap is {MAX_HOSTS}.")
        return [str(ip_address(int(start) + i)) for i in range(width)]
    return [token]


def normalize(token: str, default_port: int) -> tuple[str, int, bool]:
    text = token.strip()
    port = default_port
    explicit = False
    if "://" in text:
        from urllib.parse import urlparse

        url = urlparse(text)
        text = (url.hostname or "").strip("[]")
        if url.port:
            port = url.port
            explicit = True
        else:
            port = 80 if url.scheme == "http" else 443
    elif text.startswith("["):
        host, _, maybe = text[1:].partition("]")
        text = host
        if maybe.startswith(":"):
            port = int(maybe[1:])
            explicit = True
    elif text.count(":") == 1 and text.rsplit(":", 1)[1].isdigit():
        text, port_s = text.rsplit(":", 1)
        port = int(port_s)
        explicit = True
    return text, port, explicit


def extra_port_list(text: str) -> list[int]:
    ports: list[int] = []
    for token in text.replace(",", " ").split():
        if not token.isdigit():
            raise SystemExit(f"{token} is not a port.")
        port = int(token)
        if port < 1 or port > 65535:
            raise SystemExit(f"{token} is not a valid port.")
        if port not in ports:
            ports.append(port)
    if len(ports) > 32:
        raise SystemExit("Add at most 32 custom ports.")
    return ports


def listener_ports(port: int, explicit: bool, web: bool, extras: list[int]) -> list[int]:
    ports: set[int] = set()
    if web:
        ports.update(WEB_PORTS)
        if explicit:
            ports.add(port)
    else:
        ports.add(port)
    ports.update(extras)
    return sorted(ports)


def english_join(items: list[str]) -> str:
    if len(items) <= 1:
        return items[0] if items else ""
    return ", ".join(items[:-1]) + ", and " + items[-1]


def suite_note(name: str) -> str:
    if "GCM" in name or "CHACHA" in name or "POLY1305" in name:
        if name.startswith("AES"):
            return "weak"
        return "accepted"
    return "weak"


def one_suite(ip: str, port: int, host: str, name: str, tls13: bool) -> bool:
    if tls13:
        import os

        cipher_id = {
            "TLS_AES_128_GCM_SHA256": 0x1301,
            "TLS_AES_256_GCM_SHA384": 0x1302,
            "TLS_CHACHA20_POLY1305_SHA256": 0x1303,
            "TLS_AES_128_CCM_SHA256": 0x1304,
        }[name]
        result = raw_hello(ip, port, host, [0x001D], [(0x001D, os.urandom(32))], [cipher_id])
        return result.get("cipher") == cipher_id
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(f"{name}:@SECLEVEL=0")
    except ssl.SSLError:
        return False
    try:
        with socket.create_connection((ip, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False


def catalog(ip: str, port: int, host: str, protocols: dict, negotiated: str | None) -> list[dict]:
    from concurrent.futures import ThreadPoolExecutor

    jobs: list[tuple[str, bool, str]] = []
    if protocols.get("tls13") == "yes":
        jobs += [(name, True, "TLSv1.3") for name in TLS13_SUITES]
    if any(protocols.get(key) == "yes" for key in ("tls12", "tls11", "tls10")):
        jobs += [(name, False, "TLSv1.2") for name in TLS12_SUITES]
    found: list[dict] = []
    if jobs:
        with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as pool:
            answers = list(pool.map(lambda job: (job, one_suite(ip, port, host, job[0], job[1])), jobs))
        for (name, _tls13, protocol), ok in answers:
            if ok:
                found.append({"protocol": protocol, "name": name, "note": "accepted" if protocol == "TLSv1.3" else suite_note(name)})
    if negotiated:
        hit = next((row for row in found if row["name"] == negotiated), None)
        if hit and hit["note"] != "weak":
            hit["note"] = "negotiated"
        elif not hit:
            found.insert(0, {"protocol": "TLS", "name": negotiated, "note": "negotiated"})
    return found


def hybrid_full(ip: str, port: int, host: str) -> dict | None:
    script = Path(__file__).with_name("hybrid.cjs")
    try:
        out = subprocess.check_output(
            ["node", str(script), ip, str(port), host],
            timeout=40,
            text=True,
        )
        parsed = json.loads(out)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
    needed = ("x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024")
    if not all(key in parsed for key in needed):
        return None
    return {key: parsed[key] for key in needed}


def assess_host(host: str, port: int) -> dict:
    try:
        ip = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
    except socket.gaierror:
        return {"host": host, "port": port, "error": "did not resolve", "reachable": False}

    probes = {
        "tls13": tls_attempt(ip, port, host, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3),
        "tls12": tls_attempt(ip, port, host, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2),
        "tls11": tls_attempt(ip, port, host, ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1, "DEFAULT:@SECLEVEL=0"),
        "tls10": tls_attempt(ip, port, host, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1, "DEFAULT:@SECLEVEL=0"),
    }
    protocols = {name: version_flag(result) for name, result in probes.items()}
    best = next((probes[k] for k in ("tls13", "tls12", "tls11", "tls10") if probes[k].get("ok")), None)
    if not best:
        return {"host": host, "port": port, "ip": ip, "reachable": False, "protocols": protocols, "error": "no handshake"}

    pqc = {"x25519mlkem768": "untested", "secp256r1mlkem768": "untested", "secp384r1mlkem1024": "untested"}
    if protocols["tls13"] == "yes":
        full = hybrid_full(ip, port, host)
        if full:
            pqc = full
        else:
            pqc = {key: "untested" for key in pqc}
    elif protocols["tls13"] == "unknown":
        pqc = {key: "untested" for key in pqc}

    leaf = best.get("cert_der")
    cert_summary = None
    if leaf:
        try:
            decoded = ssl._ssl._test_decode_cert(  # noqa: SLF001 — read-only local decode
                _write_temp_cert(leaf)
            )
        except Exception:
            decoded = None
        cert_summary = decoded

    findings = []
    if protocols["tls10"] == "yes":
        findings.append(("critical", "TLS 1.0 accepted", "RFC 8996; SP 800-52 Rev. 2"))
    if protocols["tls11"] == "yes":
        findings.append(("high", "TLS 1.1 accepted", "RFC 8996; SP 800-52 Rev. 2"))
    if protocols["tls13"] == "unknown":
        findings.append(("high", "TLS 1.3 did not complete. The hybrid groups were not tested. That is a coverage gap, not a refusal.", "IR 8547"))
    elif protocols["tls13"] != "yes":
        findings.append(("high", "TLS 1.3 absent, so X25519MLKEM768 cannot be negotiated", "IR 8547; hybrid group 0x11EC"))
    elif pqc["x25519mlkem768"] == "absent" and pqc.get("secp384r1mlkem1024") != "supported" and pqc.get("secp256r1mlkem768") != "supported":
        findings.append(("high", "TLS 1.3 without a hybrid ML-KEM group", "FIPS 203; IR 8547 final 27 Oct 2026"))
    elif pqc.get("secp384r1mlkem1024") == "supported" and pqc["x25519mlkem768"] == "absent":
        findings.append(("info", "On this path, SecP384r1MLKEM1024 (ML-KEM-1024) finished. That is hybrid key establishment, not a post-quantum system. Do not remove it. X25519MLKEM768 was not accepted. Add it if browser clients must negotiate a hybrid. Do not remove TLS 1.2 until you know which clients still require it.", "FIPS 203; CNSA 2.0"))
    elif pqc["x25519mlkem768"] == "preferred":
        older = []
        if protocols["tls10"] == "yes" or protocols["tls11"] == "yes":
            older.append("TLS 1.0 and TLS 1.1")
        if protocols["tls12"] == "yes":
            older.append("TLS 1.2")
        if older:
            findings.append(
                (
                    "info",
                    "X25519MLKEM768 is preferred. Do not remove it. "
                    + english_join(older)
                    + " still accepted. Keep TLS 1.2 until you know which clients need it. Do not remove a suite a named client still requires.",
                    "FIPS 203; RFC 8996",
                )
            )
        else:
            findings.append(
                (
                    "info",
                    "Prefers X25519MLKEM768. No weaker TLS version was accepted. The certificate signature is still classical.",
                    "FIPS 203; FIPS 204",
                )
            )
    elif pqc["x25519mlkem768"] == "supported":
        findings.append(
            (
                "info",
                "On this path, X25519MLKEM768 finished when it was the only group, and the handshake that also offered X25519 finished on X25519. Prefer the hybrid. Do not remove it. That is not a post-quantum system.",
                "FIPS 203; RFC 10024",
            )
        )
    if pqc.get("secp384r1mlkem1024") == "absent" and pqc["x25519mlkem768"] in ("preferred", "supported"):
        findings.append(("info", "SecP384r1MLKEM1024 was not accepted. That is ML-KEM-1024. A listener that already supports X25519MLKEM768 is not failed for this. Add 0x11ED only where the profile requires it.", "CNSA 2.0; FIPS 203"))

    return {
        "host": host,
        "port": port,
        "ip": ip,
        "reachable": True,
        "protocols": protocols,
        "negotiated": best.get("version"),
        "cipher": best.get("cipher"),
        "pqc": pqc,
        "ciphers": catalog(ip, port, host, protocols, best.get("cipher")),
        "certificate": _shrink_cert(cert_summary),
        "findings": [{"severity": s, "title": t, "citation": c} for s, t, c in findings],
    }


def _write_temp_cert(der: bytes) -> str:
    import tempfile

    handle = tempfile.NamedTemporaryFile(prefix="hndl-", suffix=".pem", delete=False)
    handle.write(ssl.DER_cert_to_PEM_cert(der).encode())
    handle.close()
    return handle.name


def _shrink_cert(cert: dict | None) -> dict | None:
    if not cert:
        return None
    subject = cert.get("subject")
    return {
        "subject": subject,
        "issuer": cert.get("issuer"),
        "notAfter": cert.get("notAfter"),
        "subjectAltName": cert.get("subjectAltName"),
        "serialNumber": cert.get("serialNumber"),
    }


def compare_passes(before: list, after: list) -> dict:
    prior = {f"{h.get('host')}:{h.get('port')}": h for h in before}
    nxt = {f"{h.get('host')}:{h.get('port')}": h for h in after}
    changes = []

    def add(direction: str, host: str, text: str) -> None:
        changes.append({"direction": direction, "host": host, "text": text})

    for name, now in nxt.items():
        was = prior.get(name)
        if not was:
            continue
        if not was.get("reachable") and now.get("reachable"):
            add("improved", name, "A handshake completed. It was a coverage gap.")
            continue
        if was.get("reachable") and not now.get("reachable"):
            add("regressed", name, "No handshake completed. The earlier pass did.")
            continue
        if not (was.get("reachable") and now.get("reachable")):
            continue
        wp, np_ = was.get("protocols") or {}, now.get("protocols") or {}
        for label, field, bad in (("TLS 1.0", "tls10", True), ("TLS 1.1", "tls11", True), ("TLS 1.3", "tls13", False)):
            old, new = wp.get(field), np_.get(field)
            if old == new or old not in ("yes", "no") or new not in ("yes", "no"):
                continue
            turned_on = old != "yes" and new == "yes"
            bad_direction = turned_on if bad else not turned_on
            add(
                "regressed" if bad_direction else "improved",
                name,
                f"{label} is now accepted." if turned_on else f"{label} is no longer accepted.",
            )
        wq = (was.get("pqc") or {}).get("x25519mlkem768")
        nq = (now.get("pqc") or {}).get("x25519mlkem768")
        rank = {"untested": 0, "absent": 1, "supported": 2, "preferred": 3}
        if wq in rank and nq in rank and wq != nq and "untested" not in (wq, nq):
            add(
                "improved" if rank[nq] > rank[wq] else "regressed",
                name,
                f"X25519MLKEM768 moved from {wq} to {nq}.",
            )
    added = [name for name in nxt if name not in prior]
    removed = [name for name in prior if name not in nxt]
    return {
        "improved": sum(1 for c in changes if c["direction"] == "improved"),
        "regressed": sum(1 for c in changes if c["direction"] == "regressed"),
        "added": added,
        "removed": removed,
        "changes": changes,
    }


def command_lines(host: dict) -> list[str]:
    """The ssl and ClientHello calls this collector made. openssl is not invoked."""
    ip = host.get("ip")
    if not ip:
        return []
    port = host["port"]
    name = host["host"]
    target = f"{ip}:{port}"
    lines = [
        f"ssl TLSv1_3 only  {target}  server_hostname={name}",
        f"ssl TLSv1_2 only  {target}  server_hostname={name}",
        f"ssl TLSv1_1 only  {target}  server_hostname={name}  ciphers=DEFAULT:@SECLEVEL=0",
        f"ssl TLSv1 only  {target}  server_hostname={name}  ciphers=DEFAULT:@SECLEVEL=0",
    ]
    proto = host.get("protocols") or {}
    if not host.get("reachable"):
        return lines
    if proto.get("tls13") == "yes":
        lines.append(f"node tls.connect {target} servername={name} minVersion=TLSv1.3 ecdhCurve=X25519MLKEM768")
        lines.append(f"node tls.connect {target} servername={name} minVersion=TLSv1.3 ecdhCurve=X25519:X25519MLKEM768")
        lines.append(f"node tls.connect {target} servername={name} minVersion=TLSv1.3 ecdhCurve=SecP256r1MLKEM768")
        lines.append(f"node tls.connect {target} servername={name} minVersion=TLSv1.3 ecdhCurve=SecP384r1MLKEM1024")
        for suite in TLS13_SUITES:
            lines.append(f"ClientHello {target} SNI={name} cipher={suite} groups=0x001D key_share=X25519")
    if any(proto.get(key) == "yes" for key in ("tls12", "tls11", "tls10")):
        for suite in TLS12_SUITES:
            lines.append(f"ssl TLSv1_2 only  {target}  server_hostname={name}  ciphers={suite}:@SECLEVEL=0")
    return lines


def render(report: dict) -> str:
    lines = [
        f"HNDL  {report['engagement']}",
        "Jason Maynard  ·  MIT License",
        f"Observed {report['createdAt']}   shelf-life assumption: {report['shelf']}",
        "",
        "This is a point-in-time handshake observation, not a certification.",
        "RSA-2048 is the SP 800-131A floor, not a pass under IR 8547 (deprecated after 2030, disallowed after 2035, every size).",
        "TLS 1.0 and TLS 1.1 are already prohibited (RFC 8996). X25519MLKEM768 is IANA 0x11EC, not 'ECC22215'.",
        "A website test is TLS on TCP: version-pinned handshakes, then CBC and static RSA lists if anything older than TLS 1.3 answered, then completed TLS 1.3 handshakes for 0x11EC, 0x11EB and 0x11ED if TLS 1.3 answered. 3DES is not offered: this OpenSSL build has no 3DES cipher, so that result is untested, not a pass. openssl is not invoked. A finished hybrid is this path only. It is not proof the system is post-quantum, and a suite that was not offered is untested, not gone. IKE, SSH, firmware signatures, and code signing are not tested.",
        "Aim the first cipher cut at the end of 2027. CNSSP 15 (1 Jan 2027), the Canadian Treasury Board SPIN (1 Apr 2027) and NIST's own pilot (31 Dec 2027, EO 14412) are already dated. They do not replace IR 8547 (deprecated after 2030, disallowed after 2035).",
        "",
    ]
    delta = report.get("changes")
    if delta:
        lines.append(
            f"Since the previous pass: {delta['improved']} improvements, {delta['regressed']} regressions."
        )
        for change in delta["changes"]:
            word = "Improved" if change["direction"] == "improved" else "Regressed"
            lines.append(f"  {word}. {change['host']}. {change['text']}")
        if delta.get("added"):
            lines.append("  New in this pass: " + ", ".join(delta["added"]))
        if delta.get("removed"):
            lines.append("  No longer in scope: " + ", ".join(delta["removed"]))
        if not delta["changes"] and not delta.get("added") and not delta.get("removed"):
            lines.append("  No change on the controls this collector watches.")
        lines.append("")
    for host in report["hosts"]:
        lines.append(f"— {host['host']}:{host['port']}")
        if not host.get("reachable"):
            lines.append(f"  no handshake  {host.get('error', '')}")
            cmds = command_lines(host)
            if cmds:
                lines.append("  commands (ssl and raw ClientHello; openssl was not invoked):")
                lines.extend(f"    {cmd}" for cmd in cmds)
            lines.append("")
            continue
        proto = host["protocols"]
        lines.append(
            "  TLS 1.0 {tls10}   1.1 {tls11}   1.2 {tls12}   1.3 {tls13}   cipher {cipher}".format(
                cipher=host.get("cipher"), **proto
            )
        )
        pqc = host["pqc"]
        lines.append(
            f"  X25519MLKEM768 {pqc['x25519mlkem768']}   SecP256r1MLKEM768 {pqc['secp256r1mlkem768']}   SecP384r1MLKEM1024 {pqc['secp384r1mlkem1024']}"
        )
        if proto.get("tls13") == "yes" and pqc.get("x25519mlkem768") == "preferred":
            older = []
            if proto.get("tls10") == "yes" or proto.get("tls11") == "yes":
                older.append("TLS 1.0 and TLS 1.1")
            if proto.get("tls12") == "yes":
                older.append("TLS 1.2")
            if older:
                lines.append("  PQC: X25519MLKEM768 preferred. Deprecate and remove " + " and ".join(older) + ".")
            else:
                lines.append(
                    "  PQC: X25519MLKEM768 preferred. No weaker TLS version was accepted. The certificate signature is still classical."
                )
        elif proto.get("tls13") == "yes" and pqc.get("x25519mlkem768") == "supported":
            lines.append(
                "  X25519MLKEM768 is supported and not preferred. Prefer that group. Do not remove it. Retire the classical group clients still finish on."
            )
        elif proto.get("tls13") == "yes":
            lines.append("  TLS 1.3 is in place. This application did not accept X25519MLKEM768. It is not hybrid-ready until it prefers one.")
        for suite in host.get("ciphers") or []:
            mark = f" [{suite['note']}]" if suite.get("note") in ("negotiated", "weak") else ""
            lines.append(f"  suite {suite['protocol']} {suite['name']}{mark}")
        for finding in host["findings"]:
            lines.append(f"  [{finding['severity']}] {finding['title']}  ({finding['citation']})")
        lines.append("  commands (ssl and raw ClientHello; openssl was not invoked):")
        lines.extend(f"    {cmd}" for cmd in command_lines(host))
        lines.append("")
    lines.append("Authorized use only. No exploit traffic. Not legal advice. The suite list is HNDL's catalog, not every IANA name.")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="HNDL TLS / PQC risk collector")
    parser.add_argument("targets", nargs="+", help="hostname, URL, IPv4, subnet, or range")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--web-ports", action="store_true", help="also scan 443, 8443, 4443, 9443, 8080, 8000, 8888, and 80")
    parser.add_argument("--ports", default="", help="extra ports, comma-separated, added to every target")
    parser.add_argument("--shelf", choices=("short", "multi", "long"), default="multi")
    parser.add_argument("--engagement", default="Command-line assessment")
    parser.add_argument("--workers", type=int, default=16, help="concurrent listeners, 1 to 64")
    parser.add_argument("--prior", help="earlier JSON pass; the new report lists what changed")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    extras = extra_port_list(args.ports)
    hosts: list[tuple[str, int]] = []
    for token in args.targets:
        for item in expand(token):
            host, port, explicit = normalize(item, args.port)
            for listener in listener_ports(port, explicit, args.web_ports, extras):
                hosts.append((host, listener))
    seen = set()
    unique = []
    for host, port in hosts:
        key = (host.lower(), port)
        if key in seen:
            continue
        seen.add(key)
        unique.append((host, port))
    if len(unique) > MAX_HOSTS:
        raise SystemExit(f"{len(unique)} listeners after ports were applied. Cap is {MAX_HOSTS}.")
    if not unique:
        raise SystemExit("No targets.")

    from concurrent.futures import ThreadPoolExecutor, as_completed
    import threading

    workers = max(1, min(args.workers, 64, len(unique)))
    results: list[dict | None] = [None] * len(unique)
    done = 0
    lock = threading.Lock()

    def job(index: int, host: str, port: int) -> tuple[int, dict]:
        nonlocal done
        row = assess_host(host, port)
        with lock:
            done += 1
            if done % 25 == 0 or done == len(unique):
                print(f"hndl: {done}/{len(unique)}", file=sys.stderr)
        return index, row

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(job, i, host, port) for i, (host, port) in enumerate(unique)]
        for future in as_completed(futures):
            index, row = future.result()
            results[index] = row

    report = {
        "tool": "HNDL",
        "author": "Jason Maynard",
        "license": "MIT",
        "engagement": args.engagement,
        "shelf": args.shelf,
        "createdAt": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "hosts": results,
        "disclaimer": "Point-in-time handshakes. Authorized targets only. Not a certification. IR 8547 final 27 Oct 2026 is the quantum baseline.",
    }
    if args.prior:
        try:
            with open(args.prior, encoding="utf-8") as handle:
                earlier = json.load(handle)
        except OSError as exc:
            raise SystemExit(f"Could not read {args.prior}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{args.prior} is not a JSON pass: {exc}") from exc
        if not isinstance(earlier, dict) or not isinstance(earlier.get("hosts"), list):
            raise SystemExit(f"{args.prior} has no host list. Pass a JSON report from this collector.")
        report["changes"] = compare_passes(earlier["hosts"], results)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
