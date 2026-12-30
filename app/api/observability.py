"""
app.api.observability Docstring
"""
from __future__ import annotations

import asyncio
import datetime
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
from typing import Any, cast
from urllib.parse import urlparse

import dns.exception
import dns.flags
import dns.rdatatype
import dns.resolver
import httpx
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from app.core.eventing import is_loopback_client_host

router = APIRouter(prefix="/_ops/observability", tags=["observability"])

_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _require_loopback(request: Request) -> str:
    host = request.client.host if request.client else None
    if not is_loopback_client_host(host):
        raise HTTPException(status_code=403, detail="loopback_only")
    return host or ""


def _normalize_target(raw_target: str) -> tuple[str, str]:
    value = (raw_target or "").strip()
    if not value:
        raise HTTPException(status_code=400, detail="target is required")
    if len(value) > 255:
        raise HTTPException(status_code=400, detail="target is too long")

    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1].strip()

    try:
        ip_obj = ipaddress.ip_address(value)
        return str(ip_obj), "ip"
    except ValueError:
        pass

    domain = value.lower().rstrip(".")
    labels = domain.split(".")
    if len(labels) < 2:
        raise HTTPException(status_code=400, detail="target must be a valid domain or IP address")
    if len(domain) > 253:
        raise HTTPException(status_code=400, detail="target must be a valid domain or IP address")
    if any(not label or not _DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        raise HTTPException(status_code=400, detail="target must be a valid domain or IP address")
    return domain, "domain"


def _resolve_dns_records(target: str, target_type: str) -> tuple[dict[str, Any], list[str]]:
    notes: list[str] = []
    result: dict[str, Any] = {"a": [], "aaaa": [], "errors": []}
    if target_type != "domain":
        notes.append("DNS A/AAAA checks are applied to domain targets")
        return result, notes

    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 2.0
    resolver.lifetime = 3.0

    for rtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(target, rtype, raise_on_no_answer=False)
            if answers.rrset:
                rrset = answers.rrset
                values = sorted({str(item) for item in rrset})
            else:
                values = []
            result[rtype.lower()] = values
        except dns.resolver.NXDOMAIN:
            result["errors"].append("domain does not exist")
            break
        except dns.resolver.NoAnswer:
            result[rtype.lower()] = []
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            result["errors"].append(f"{rtype} lookup failed: {exc}")

    return result, notes


def _probe_dnssec(target: str, target_type: str) -> tuple[dict[str, str], list[str]]:
    notes: list[str] = []
    if target_type != "domain":
        return {
            "status": "unknown",
            "note": "DNSSEC applies to DNS names, not direct IP targets",
        }, notes

    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 2.0
    resolver.lifetime = 3.0
    resolver.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)

    for rtype in ("A", "AAAA", "SOA"):
        try:
            answer = resolver.resolve(target, rtype, raise_on_no_answer=False)
            response = answer.response
            has_rrsig = any(rrset.rdtype == dns.rdatatype.RRSIG for rrset in response.answer)
            if has_rrsig:
                return {"status": "signed", "note": f"RRSIG observed on {rtype} response"}, notes
        except dns.resolver.NXDOMAIN:
            return {"status": "unknown", "note": "target domain does not exist"}, notes
        except dns.exception.Timeout:
            notes.append(f"DNSSEC check timed out on {rtype}")
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            notes.append(f"DNSSEC check error on {rtype}: {exc}")

    note = "No RRSIG observed from resolver response"
    if notes:
        note = f"{note}; resolver limitations may apply"
    return {"status": "unknown", "note": note}, notes


def _extract_dn_field(items: Any, key: str) -> str:
    try:
        for part in cast(Any, items) or ():
            for item in cast(Any, part) or ():
                if not isinstance(item, (tuple, list)) or len(item) != 2:
                    continue
                item_key, item_value = item
                if item_key == key:
                    return str(item_value or "")
    except (TypeError, ValueError):
        return ""
    return ""


def _probe_tls(target: str, target_type: str) -> tuple[dict[str, Any], list[str]]:
    notes: list[str] = []
    summary: dict[str, Any] = {
        "reachable": False,
        "issuer": "",
        "subject_common_name": "",
        "san_count": 0,
        "not_before": "",
        "not_after": "",
        "chain_length": 0,
        "error": "",
    }

    connect_host = target
    server_hostname = target if target_type == "domain" else None
    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((connect_host, 443), timeout=4.0) as tcp_sock:
            with ctx.wrap_socket(tcp_sock, server_hostname=server_hostname) as tls_sock:
                cert = cast(Any, tls_sock.getpeercert()) or {}
                summary["reachable"] = True
                summary["issuer"] = _extract_dn_field(cert.get("issuer", ()), "commonName")
                summary["subject_common_name"] = _extract_dn_field(
                    cert.get("subject", ()),
                    "commonName",
                )
                summary["san_count"] = len(cert.get("subjectAltName", ()))
                summary["not_before"] = cert.get("notBefore", "")
                summary["not_after"] = cert.get("notAfter", "")
                get_chain = getattr(tls_sock, "get_verified_chain", None)
                if callable(get_chain):
                    try:
                        chain = get_chain()
                        if isinstance(chain, (list, tuple)):
                            summary["chain_length"] = len(chain)
                    except (ssl.SSLError, OSError, ValueError, TypeError):
                        notes.append("TLS chain length unavailable from runtime")
                else:
                    notes.append("TLS chain length unavailable from runtime")
    except (ssl.SSLError, socket.timeout, OSError, ValueError) as exc:
        summary["error"] = str(exc)

    return summary, notes


def _read_proxy_headers(headers: httpx.Headers) -> dict[str, str]:
    return {
        "server": headers.get("server", ""),
        "via": headers.get("via", ""),
        "x_forwarded_for": headers.get("x-forwarded-for", ""),
        "x_real_ip": headers.get("x-real-ip", ""),
        "cf_ray": headers.get("cf-ray", ""),
        "x_cache": headers.get("x-cache", ""),
        "x_served_by": headers.get("x-served-by", ""),
    }


def _service_host() -> str:
    base = _service_base_url()
    parsed = urlparse(base)
    host = (parsed.hostname or "").strip().lower()
    return host or "glitter.kr"


def _service_base_url() -> str:
    base = (os.getenv("BASE_URL") or "").strip().rstrip("/")
    if base:
        return base
    return "https://glitter.kr"


def _run_command(cmd: list[str], timeout_sec: float = 2.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError):
        return -1, "", ""


def _split_host_port(value: str) -> tuple[str, int] | None:
    text = (value or "").strip()
    if not text:
        return None
    if text.startswith("[") and "]:" in text:
        end = text.rfind("]:")
        host = text[1:end]
        port_text = text[end + 2 :]
    else:
        if ":" not in text:
            return None
        host, port_text = text.rsplit(":", 1)
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not host or host == "*":
        host = "0.0.0.0"
    if host == ":::":
        host = "::"
    return host, port


def _parse_pid_program(value: str) -> tuple[str, str]:
    text = (value or "").strip()
    if not text or text == "-":
        return "", ""
    if "/" not in text:
        return text, ""
    pid, proc = text.split("/", 1)
    return pid.strip(), proc.strip()


def _parse_netstat_listeners(text: str) -> list[dict[str, Any]]:
    listeners: list[dict[str, Any]] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith(("proto", "active")):
            continue
        parts = re.split(r"\s+", line)
        if not parts:
            continue
        proto = parts[0].lower()
        if not (proto.startswith("tcp") or proto.startswith("udp")):
            continue
        if proto.startswith("tcp"):
            if "listen" not in line.lower():
                continue
            local_idx = 3 if len(parts) >= 4 else -1
            pid_idx = 6 if len(parts) >= 7 else -1
        else:
            local_idx = 3 if len(parts) >= 4 else -1
            pid_idx = 6 if len(parts) >= 7 else -1
        if local_idx < 0:
            continue
        parsed = _split_host_port(parts[local_idx])
        if not parsed:
            continue
        ip, port = parsed
        pid, process = ("", "")
        if 0 <= pid_idx < len(parts):
            pid, process = _parse_pid_program(parts[pid_idx])
        listeners.append(
            {
                "proto": proto,
                "ip": ip,
                "port": port,
                "pid": pid,
                "process": process,
            }
        )
    return listeners


def _decode_proc_ip(hex_ip: str, is_v6: bool) -> str:
    if is_v6:
        raw = bytes.fromhex(hex_ip)
        return str(ipaddress.IPv6Address(int.from_bytes(raw, "little")))
    raw = bytes.fromhex(hex_ip)
    return str(ipaddress.IPv4Address(int.from_bytes(raw, "little")))


def _parse_proc_net(path: str, proto: str, is_v6: bool) -> list[dict[str, Any]]:
    listeners: list[dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return listeners
    for line in lines[1:]:
        parts = line.strip().split()
        if len(parts) < 4:
            continue
        local = parts[1]
        state = parts[3]
        if proto.startswith("tcp") and state != "0A":
            continue
        if ":" not in local:
            continue
        hex_ip, hex_port = local.split(":", 1)
        try:
            ip = _decode_proc_ip(hex_ip, is_v6)
            port = int(hex_port, 16)
        except (ValueError, ipaddress.AddressValueError):
            continue
        listeners.append(
            {
                "proto": proto,
                "ip": ip,
                "port": port,
                "pid": "",
                "process": "",
            }
        )
    return listeners


def _collect_listeners() -> list[dict[str, Any]]:
    for cmd in (["netstat", "-tulnp"], ["netstat", "-tuln"]):
        code, out, err = _run_command(cmd, timeout_sec=2.0)
        if code >= 0 and (out or err):
            parsed = _parse_netstat_listeners(out)
            if parsed:
                return parsed
    fallback: list[dict[str, Any]] = []
    fallback.extend(_parse_proc_net("/proc/net/tcp", "tcp", False))
    fallback.extend(_parse_proc_net("/proc/net/tcp6", "tcp6", True))
    fallback.extend(_parse_proc_net("/proc/net/udp", "udp", False))
    fallback.extend(_parse_proc_net("/proc/net/udp6", "udp6", True))
    return fallback


def _is_loopback_ip(ip_text: str) -> bool:
    value = (ip_text or "").strip()
    if not value:
        return False
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _is_public_candidate_ip(ip_text: str) -> bool:
    value = (ip_text or "").strip()
    if value in ("0.0.0.0", "::"):
        return True
    try:
        ip_obj = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    )


def _detect_dsm_firewall_state() -> tuple[str, str]:
    commands = [
        ["/usr/syno/bin/synofirewall", "--info"],
        ["synofirewall", "--info"],
        ["/usr/syno/sbin/synofirewall", "--status"],
        ["synofirewall", "--status"],
        ["/usr/syno/sbin/synofirewalltool", "--get_state"],
        ["synofirewalltool", "--get_state"],
    ]
    for cmd in commands:
        code, out, err = _run_command(cmd, timeout_sec=1.5)
        if code < 0:
            continue
        raw = f"{out}\n{err}".strip()
        if not raw:
            continue
        if cmd[-1] == "--info":
            try:
                payload = json.loads(raw)
                fw_enabled = payload.get("fw_enabled", None)
                if fw_enabled in (0, "0", False):
                    return "disabled", raw
                if fw_enabled in (1, "1", True):
                    return "enabled", raw
            except (ValueError, TypeError):
                pass
        text = raw.lower()
        if "disable" in text or "off" in text:
            return "disabled", text
        if "enable" in text or "on" in text:
            return "enabled", text
    return "unknown", "DSM firewall state unavailable"


def _check_dns_resolution(host: str) -> dict[str, str]:
    dns_results, _ = _resolve_dns_records(host, "domain")
    resolver_ips = set(dns_results.get("a", [])) | set(dns_results.get("aaaa", []))
    socket_ips: set[str] = set()
    try:
        for res in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
            socket_ips.add(str(res[4][0]))
    except (socket.gaierror, OSError, ValueError):
        return {
            "name": "DNS Resolution",
            "status": "warning",
            "message": "DNS resolved but local socket observation was unavailable",
        }

    if not resolver_ips:
        return {
            "name": "DNS Resolution",
            "status": "drift",
            "message": "No A/AAAA records were resolved",
        }
    if socket_ips and resolver_ips != socket_ips:
        return {
            "name": "DNS Resolution",
            "status": "warning",
            "message": "Resolver and socket address sets differ",
        }
    return {
        "name": "DNS Resolution",
        "status": "ok",
        "message": "DNS resolution matches expected baseline",
    }


def _check_tls_window(host: str) -> dict[str, str]:
    tls, _ = _probe_tls(host, "domain")
    if tls.get("error"):
        return {
            "name": "TLS Expiration Window",
            "status": "drift",
            "message": f"TLS probe failed: {tls['error']}",
        }
    not_after = (tls.get("not_after") or "").strip()
    if not not_after:
        return {
            "name": "TLS Expiration Window",
            "status": "warning",
            "message": "Certificate expiry date unavailable",
        }
    try:
        expires_at = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        now = datetime.datetime.now(datetime.timezone.utc)
        expires_utc = expires_at.replace(tzinfo=datetime.timezone.utc)
        days_left = (expires_utc - now).days
    except ValueError:
        return {
            "name": "TLS Expiration Window",
            "status": "warning",
            "message": "Certificate expiry date format is unknown",
        }

    if days_left <= 7:
        return {
            "name": "TLS Expiration Window",
            "status": "drift",
            "message": f"Certificate expires in {days_left} day(s)",
        }
    if days_left <= 30:
        return {
            "name": "TLS Expiration Window",
            "status": "warning",
            "message": f"Certificate expires in {days_left} day(s)",
        }
    return {
        "name": "TLS Expiration Window",
        "status": "ok",
        "message": f"Certificate expires in {days_left} day(s)",
    }


def _check_dnssec(host: str) -> dict[str, str]:
    dnssec, _ = _probe_dnssec(host, "domain")
    status = (dnssec.get("status") or "").lower()
    note = dnssec.get("note") or ""
    if status == "signed":
        return {
            "name": "DNSSEC State",
            "status": "ok",
            "message": note or "DNSSEC signatures detected",
        }
    return {
        "name": "DNSSEC State",
        "status": "warning",
        "message": note or "DNSSEC is ambiguous from resolver observation",
    }


def _txt_records(name: str) -> list[str]:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 2.0
    resolver.lifetime = 3.0
    values: list[str] = []
    try:
        answers = resolver.resolve(name, "TXT", raise_on_no_answer=False)
        if answers.rrset:
            rrset = answers.rrset
            for item in rrset:
                strings = cast(Any, getattr(item, "strings", ()))
                txt = "".join(part.decode("utf-8", "replace") for part in strings)
                values.append(txt)
    except (dns.exception.DNSException, OSError, ValueError):
        return []
    return values


def _check_spf_dmarc(host: str) -> dict[str, str]:
    host_txt = _txt_records(host)
    dmarc_txt = _txt_records(f"_dmarc.{host}")
    has_spf = any(v.lower().startswith("v=spf1") for v in host_txt)
    has_dmarc = any(v.lower().startswith("v=dmarc1") for v in dmarc_txt)
    if has_spf and has_dmarc:
        return {
            "name": "SPF/DMARC",
            "status": "ok",
            "message": "SPF and DMARC records are present",
        }
    if has_spf or has_dmarc:
        return {
            "name": "SPF/DMARC",
            "status": "warning",
            "message": "One of SPF or DMARC record is missing",
        }
    return {
        "name": "SPF/DMARC",
        "status": "drift",
        "message": "SPF and DMARC records are missing",
    }


def _check_open_ports() -> dict[str, str]:
    managed_ports = {8000, 3306, 5432, 6379}
    loopback_message = (
        "Managed ports are loopback-only; external reachability requires "
        "proxy/firewall changes."
    )
    listeners = [l for l in _collect_listeners() if int(l.get("port") or 0) in managed_ports]
    if not listeners:
        return {
            "name": "Open Port Baseline",
            "status": "ok",
            "message": loopback_message,
        }
    offending: dict[int, set[str]] = {}
    for item in listeners:
        port = int(item.get("port") or 0)
        ip_text = str(item.get("ip") or "")
        if not _is_loopback_ip(ip_text):
            offending.setdefault(port, set()).add(ip_text)
    if not offending:
        return {
            "name": "Open Port Baseline",
            "status": "ok",
            "message": loopback_message,
        }
    offender_parts = [
        f"{port}({', '.join(sorted(addrs))})"
        for port, addrs in sorted(offending.items())
    ]
    state, _ = _detect_dsm_firewall_state()
    if state == "disabled":
        public_candidates = any(
            _is_public_candidate_ip(addr)
            for addrs in offending.values()
            for addr in addrs
        )
        if public_candidates:
            return {
                "name": "Open Port Baseline",
                "status": "drift",
                "message": (
                    "Managed port bindings are non-loopback with firewall disabled: "
                    + "; ".join(offender_parts)
                ),
            }
    return {
        "name": "Open Port Baseline",
        "status": "warning",
        "message": (
            "Managed ports with non-loopback bindings: "
            + "; ".join(offender_parts)
            + f". Firewall state: {state}."
        ),
    }


async def _check_proxy_headers(_host: str) -> dict[str, str]:
    listeners = [l for l in _collect_listeners() if int(l.get("port") or 0) == 8000]
    if not listeners:
        return {
            "name": "Reverse Proxy Headers",
            "status": "warning",
            "message": (
                "Upstream listener on 8000 was not detected; "
                "cannot confirm loopback-only binding."
            ),
        }
    if all(_is_loopback_ip(str(item.get("ip") or "")) for item in listeners):
        return {
            "name": "Reverse Proxy Headers",
            "status": "ok",
            "message": (
                "Reverse proxy headers are expected behind nginx; "
                "upstream is loopback-only."
            ),
        }
    return {
        "name": "Reverse Proxy Headers",
        "status": "warning",
        "message": (
            "Upstream is not loopback-only; ensure direct access is restricted "
            "to nginx and proxy trust is bounded."
        ),
    }


async def _health_probe_once(base_url: str, timeout: httpx.Timeout) -> tuple[bool, str]:
    url = f"{base_url}/health"
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        response = await client.get(
            url,
            headers={"User-Agent": "glitter-drift-detector/1.0"},
        )
    if response.status_code != 200:
        return False, f"Health endpoint returned {response.status_code}"
    payload = response.json()
    if payload.get("ok") is True:
        return True, "Health endpoint is healthy"
    return False, "Health endpoint response is missing ok=true"


async def _check_internal_health() -> dict[str, str]:
    timeout = httpx.Timeout(connect=2.0, read=2.0, write=2.0, pool=2.0)
    base_url = _service_base_url()
    failures: list[str] = []
    for _ in range(2):
        try:
            ok, message = await _health_probe_once(base_url, timeout)
        except (httpx.HTTPError, OSError, ValueError) as exc:
            ok = False
            message = f"Health probe failed: {exc}"
        if ok:
            if failures:
                return {
                    "name": "Internal API Health",
                    "status": "warning",
                    "message": f"Recovered on retry after: {failures[0]}",
                }
            return {
                "name": "Internal API Health",
                "status": "ok",
                "message": message,
            }
        failures.append(message)
    return {
        "name": "Internal API Health",
        "status": "drift",
        "message": failures[-1] if failures else "Health probe failed",
    }


async def _probe_proxy_hints(target: str, target_type: str) -> tuple[dict[str, Any], list[str]]:
    notes: list[str] = []
    hints: dict[str, Any] = {
        "url": "",
        "status_code": 0,
        "server": "",
        "via": "",
        "x_forwarded_for": "",
        "x_real_ip": "",
        "cf_ray": "",
        "x_cache": "",
        "x_served_by": "",
        "error": "",
    }

    url = f"https://{target}"
    hints["url"] = url
    verify_tls = target_type == "domain"
    if target_type != "domain":
        notes.append(
            "Proxy hint request for IP uses TLS verify disabled due to hostname mismatch risk"
        )

    timeout = httpx.Timeout(connect=4.0, read=4.0, write=4.0, pool=4.0)
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            verify=verify_tls,
        ) as client:
            response = await client.get(
                url,
                headers={"User-Agent": "glitter-trust-path-verifier/1.0"},
            )
            hints["status_code"] = int(response.status_code)
            hints.update(_read_proxy_headers(response.headers))
    except (httpx.HTTPError, OSError, ValueError) as exc:
        hints["error"] = str(exc)

    return hints, notes


@router.get("/trust-path")
async def trust_path(request: Request, target: str = Query(..., min_length=1, max_length=255)):
    _require_loopback(request)
    normalized_target, target_type = _normalize_target(target)

    dns_pair, dnssec_pair, tls_pair, proxy_pair = await asyncio.gather(
        asyncio.to_thread(_resolve_dns_records, normalized_target, target_type),
        asyncio.to_thread(_probe_dnssec, normalized_target, target_type),
        asyncio.to_thread(_probe_tls, normalized_target, target_type),
        _probe_proxy_hints(normalized_target, target_type),
    )
    notes = [*dns_pair[1], *dnssec_pair[1], *tls_pair[1], *proxy_pair[1]]

    return {
        "normalized_target": normalized_target,
        "target_type": target_type,
        "dns": dns_pair[0],
        "dnssec": dnssec_pair[0],
        "tls": tls_pair[0],
        "proxy_hints": proxy_pair[0],
        "notes": notes,
    }


@router.get("/drift-detector")
async def drift_detector(request: Request):
    _require_loopback(request)
    try:
        host = _service_host()
        checks = [
            _check_dns_resolution(host),
            _check_tls_window(host),
            _check_dnssec(host),
            _check_spf_dmarc(host),
            _check_open_ports(),
            await _check_proxy_headers(host),
            await _check_internal_health(),
        ]
        return {"ok": True, "checks": checks}
    except (
        httpx.HTTPError,
        dns.exception.DNSException,
        OSError,
        ValueError,
        RuntimeError,
    ) as exc:
        return JSONResponse(
            status_code=500,
            content={"ok": False, "checks": [], "error": f"Drift detection failed: {exc}"},
        )


@router.get("/exposure-model")
async def exposure_model(request: Request):
    _require_loopback(request)
    managed_ports = [8000, 3306, 5432, 6379]
    try:
        listeners = [
            item
            for item in _collect_listeners()
            if int(item.get("port") or 0) in managed_ports
        ]
        bindings = sorted(
            [
                {
                    "port": int(item.get("port") or 0),
                    "ip": str(item.get("ip") or ""),
                    "proto": str(item.get("proto") or ""),
                }
                for item in listeners
            ],
            key=lambda item: (item["port"], item["ip"], item["proto"]),
        )
        loopback_only = all(_is_loopback_ip(str(binding["ip"])) for binding in bindings)
        return {
            "ok": True,
            "managed_ports": managed_ports,
            "bindings": bindings,
            "loopback_only": loopback_only,
        }
    except (OSError, ValueError, RuntimeError) as exc:
        return JSONResponse(
            status_code=500,
            content={
                "ok": False,
                "managed_ports": managed_ports,
                "bindings": [],
                "loopback_only": False,
                "error": f"Exposure model failed: {exc}",
            },
        )
