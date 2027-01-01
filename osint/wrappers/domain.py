"""Name/domain OSINT: theHarvester across Google/Bing/DuckDuckGo, plus optional recon-ng."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..runner import ReconContext, skip_tool
from ..search import google_search
from ..util import (
    NON_CORPORATE_DOMAINS,
    dedupe,
    extract_emails,
    host_from_url,
    is_ip,
    registrable_domain,
    safe_slug,
    strip_ansi,
    truncate,
    utc_now_iso,
)

VECTOR = "domain"

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SEARCH_HOSTS = {
    "google.com", "www.google.com", "bing.com", "www.bing.com", "duckduckgo.com",
    "html.duckduckgo.com", "youtube.com", "wikipedia.org", "facebook.com", "twitter.com",
    "x.com", "linkedin.com", "instagram.com", "github.com", "reddit.com",
}


# ---------------------------------------------------------------------------
# Domain discovery for name + employer
# ---------------------------------------------------------------------------
async def discover_from_google(ctx: ReconContext) -> list[dict[str, str]]:
    if not bool(ctx.config.get("domain.use_google", True)):
        return []
    name, employer = ctx.target.full_name, ctx.target.employer
    if not name or not employer:
        return []
    query = f'"{name}" "{employer}"'
    results, error = await google_search(ctx, query, num_results=10, sleep_interval=0.5)
    if error:
        ctx.log(VECTOR, "warning", "name+employer google discovery failed query=%r error=%s", query, error)
    seen: dict[str, dict[str, str]] = {}
    for item in results:
        host = host_from_url(item.get("url"))
        domain = registrable_domain(host)
        if not domain or domain in seen:
            continue
        if domain in SEARCH_HOSTS or domain in NON_CORPORATE_DOMAINS:
            continue
        if not HOST_RE.match(domain):
            continue
        seen[domain] = {"domain": domain, "query": query, "url": item.get("url", ""), "title": item.get("title", "")}
    ctx.log(VECTOR, "info", "name+employer google discovery query=%r domains=%s error=%s", query, sorted(seen), error)
    return list(seen.values())


# ---------------------------------------------------------------------------
# theHarvester parsing
# ---------------------------------------------------------------------------
def _flatten_values(node: Any, out: list[str]) -> None:
    if isinstance(node, str):
        value = node.strip()
        if value:
            out.append(value)
    elif isinstance(node, (int, float)):
        out.append(str(node))
    elif isinstance(node, list):
        for item in node:
            _flatten_values(item, out)
    elif isinstance(node, dict):
        for key in ("host", "hostname", "name", "value", "email", "ip", "url", "address"):
            if key in node:
                _flatten_values(node[key], out)
                return
        for value in node.values():
            _flatten_values(value, out)


def _collect_harvester_json(node: Any, bucket: dict[str, list[str]], depth: int = 0) -> None:
    if depth > 8:
        return
    if isinstance(node, list):
        for item in node:
            _collect_harvester_json(item, bucket, depth + 1)
        return
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        low = str(key).lower()
        target = None
        if low in ("emails", "email"):
            target = "emails"
        elif low in ("hosts", "host", "hostnames", "subdomains"):
            target = "hosts"
        elif low in ("ips", "ip"):
            target = "ips"
        elif low in ("urls", "url"):
            target = "urls"
        if target:
            _flatten_values(value, bucket[target])
        else:
            _collect_harvester_json(value, bucket, depth + 1)


def _collect_harvester_xml(path: Path, bucket: dict[str, list[str]]) -> None:
    try:
        root = ET.parse(path).getroot()
    except Exception:
        return
    mapping = {"email": "emails", "emails": "emails", "host": "hosts", "hosts": "hosts", "ip": "ips", "ips": "ips", "url": "urls", "urls": "urls"}
    for element in root.iter():
        target = mapping.get(str(element.tag).lower())
        if target and element.text and element.text.strip():
            bucket[target].append(element.text.strip())


def parse_theharvester_stdout(text: str) -> dict[str, list[str]]:
    bucket: dict[str, list[str]] = {"emails": [], "hosts": [], "ips": [], "urls": []}
    current: str | None = None
    header_re = re.compile(r"^\s*\[\*\]\s*(?P<title>[^:\n]+?)(?:\s+found)?\s*:?\s*$", re.I)
    for raw_line in strip_ansi(text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        header = header_re.match(line)
        if header:
            title = header.group("title").strip().lower()
            if "email" in title:
                current = "emails"
            elif "host" in title or "subdomain" in title:
                current = "hosts"
            elif title.startswith("ip"):
                current = "ips"
            elif "url" in title or "link" in title:
                current = "urls"
            else:
                current = None
            continue
        if line.startswith(("---", "===", "[+]", "[-]", "[!]", "...")):
            continue
        if current is None:
            if "@" in line:
                bucket["emails"].append(line)
            continue
        if current == "emails":
            bucket["emails"].extend(extract_emails(line))
        elif current == "hosts":
            bucket["hosts"].append(line)
        elif current == "ips":
            bucket["ips"].extend(IPV4_RE.findall(line))
        elif current == "urls":
            bucket["urls"].append(line)
    return bucket


def normalize_harvester_bucket(domain: str, raw: dict[str, list[str]]) -> dict[str, list[str]]:
    emails = dedupe([e.lower() for e in extract_emails(" ".join(raw.get("emails", [])))], lower=True)
    hosts: list[str] = []
    host_ips: dict[str, str] = {}
    for entry in raw.get("hosts", []):
        text = str(entry).strip()
        if not text:
            continue
        host = text
        ip = None
        if ":" in text and not text.startswith("http"):
            left, _, right = text.partition(":")
            if HOST_RE.match(left.strip()):
                host, ip = left.strip(), right.strip()
        else:
            match = IPV4_RE.search(text)
            if match and HOST_RE.match(text.split()[0]):
                host, ip = text.split()[0], match.group(0)
        host = host.lower().rstrip(".")
        if HOST_RE.match(host):
            hosts.append(host)
            if ip and (IPV4_RE.fullmatch(ip) or is_ip(ip)):
                host_ips.setdefault(host, ip)
    ips = dedupe([i for i in raw.get("ips", []) if IPV4_RE.fullmatch(str(i).strip())])
    # Also map apex/subdomain pairs from host list
    for host in hosts:
        if host == domain or host.endswith("." + domain):
            pass
    urls = dedupe([u for u in raw.get("urls", []) if str(u).startswith(("http://", "https://"))])
    return {
        "emails": emails,
        "hosts": dedupe(hosts, lower=True),
        "ips": dedupe(ips),
        "urls": urls,
        "host_ips": host_ips,
    }


def _read_harvester_native(domain_dir: Path) -> dict[str, list[str]]:
    bucket: dict[str, list[str]] = {"emails": [], "hosts": [], "ips": [], "urls": []}
    if not domain_dir.exists():
        return bucket
    for path in sorted(domain_dir.glob("result*")):
        try:
            if path.suffix == ".json":
                _collect_harvester_json(json.loads(path.read_text(encoding="utf-8", errors="replace")), bucket)
            elif path.suffix == ".jsonl":
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        _collect_harvester_json(json.loads(line), bucket)
                    except json.JSONDecodeError:
                        continue
            elif path.suffix == ".xml":
                _collect_harvester_xml(path, bucket)
        except Exception:
            continue
    return bucket


async def run_theharvester(ctx: ReconContext, domains: list[str]) -> dict[str, Any]:
    if not domains:
        return skip_tool(ctx, vector=VECTOR, tool="theHarvester", reason="no candidate domains from target name/employer/emails/urls")
    cmd = ctx.tool("theHarvester")
    sources = str(ctx.config.get("domain.sources", "google,bing,duckduckgo"))
    limit = int(ctx.config.get("domain.harvester_limit", 100))
    root = ctx.out_dir / VECTOR / "harvester"
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    run_results: list[dict[str, Any]] = []
    statuses: list[str] = []
    for domain in domains:
        domain_dir = root / safe_slug(domain)
        domain_dir.mkdir(parents=True, exist_ok=True)
        out_base = domain_dir / "result"
        argv = [cmd, "-d", domain, "-b", sources, "-l", str(limit), "-f", str(out_base)]
        res = await ctx.run_command("theHarvester", argv, vector=VECTOR, timeout=420)
        statuses.append(res.status)
        stdout_bucket = parse_theharvester_stdout(res.stdout) if res.stdout else {"emails": [], "hosts": [], "ips": [], "urls": []}
        native_bucket = _read_harvester_native(domain_dir)
        merged = {key: stdout_bucket.get(key, []) + native_bucket.get(key, []) for key in ("emails", "hosts", "ips", "urls")}
        normalized = normalize_harvester_bucket(domain, merged)
        native_files = sorted(ctx.rel(p) for p in domain_dir.glob("result*") if p.is_file())
        run_results.append(
            {
                "domain": domain,
                "status": res.status,
                "error": res.error,
                "sources": sources,
                "emails": normalized["emails"],
                "hosts": normalized["hosts"],
                "ips": normalized["ips"],
                "urls": normalized["urls"],
                "host_ips": normalized["host_ips"],
                "native_files": native_files,
            }
        )
        ctx.log(
            VECTOR, "info", "theHarvester domain=%s status=%s emails=%d hosts=%d ips=%d",
            domain, res.status, len(normalized["emails"]), len(normalized["hosts"]), len(normalized["ips"]),
        )
        if res.status == "skipped":
            break
    all_emails = dedupe([e for r in run_results for e in r["emails"]], lower=True)
    all_hosts = dedupe([h for r in run_results for h in r["hosts"]], lower=True)
    all_ips = dedupe([i for r in run_results for i in r["ips"]])
    all_urls = dedupe([u for r in run_results for u in r["urls"]])
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {
        "tool": "theHarvester", "vector": VECTOR, "status": status,
        "domains": domains, "sources": sources, "runs": run_results,
        "emails": all_emails, "hosts": all_hosts, "ips": all_ips, "urls": all_urls,
    }
    ctx.write_json(VECTOR, "theHarvester", data)
    return data


# ---------------------------------------------------------------------------
# recon-ng
# ---------------------------------------------------------------------------
def build_recon_ng_script(workspace: str, domain: str) -> str:
    return "\n".join(
        [
            f"workspaces create {workspace}",
            "db insert domains",
            domain,
            "marketplace install recon/domains-hosts/hackertarget",
            "modules load recon/domains-hosts/hackertarget",
            f"options set SOURCE {domain}",
            "run",
            "exit",
            "",
        ]
    )


def parse_recon_ng_stdout(text: str, domain: str) -> dict[str, list[str]]:
    cleaned = strip_ansi(text or "")
    escaped = re.escape(domain.lower())
    hosts = []
    for match in re.finditer(rf"\b([a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?)*\.{escaped})\b", cleaned, re.I):
        hosts.append(match.group(1).lower())
    hosts = [h for h in dedupe(hosts, lower=True) if h != domain.lower()]
    return {"hosts": hosts, "emails": extract_emails(cleaned)}


async def run_recon_ng(ctx: ReconContext, domains: list[str]) -> dict[str, Any]:
    if not bool(ctx.config.get("domain.use_recon_ng", True)):
        return skip_tool(ctx, vector=VECTOR, tool="recon-ng", reason="domain.use_recon_ng disabled in config")
    if not domains:
        return skip_tool(ctx, vector=VECTOR, tool="recon-ng", reason="no candidate domains")
    cmd = ctx.tool("recon-ng")
    domain = domains[0]
    workspace = safe_slug(f"osint_{ctx.run_id[:10]}", 40)
    rc_path = ctx.out_dir / VECTOR / "recon-ng.rc"
    rc_path.parent.mkdir(parents=True, exist_ok=True)
    rc_path.write_text(build_recon_ng_script(workspace, domain), encoding="utf-8")
    argv = [cmd, "-w", workspace, "-r", str(rc_path)]
    res = await ctx.run_command("recon-ng", argv, vector=VECTOR, timeout=300)
    parsed = parse_recon_ng_stdout(res.stdout, domain) if res.status == "ok" else {"hosts": [], "emails": []}
    data = {
        "tool": "recon-ng", "vector": VECTOR, "status": res.status, "error": res.error,
        "domain": domain, "workspace": workspace, "hosts": parsed["hosts"], "emails": parsed["emails"],
        "resource_script": ctx.rel(rc_path),
    }
    ctx.write_json(VECTOR, "recon-ng", data)
    ctx.log(VECTOR, "info", "recon-ng domain=%s status=%s hosts=%d emails=%d", domain, res.status, len(parsed["hosts"]), len(parsed["emails"]))
    return data


# ---------------------------------------------------------------------------
# Module entry point
# ---------------------------------------------------------------------------
async def _safe(name: str, coro, ctx: ReconContext) -> dict[str, Any]:
    try:
        return await coro
    except Exception as exc:
        ctx.log(VECTOR, "exception", "%s crashed: %s: %s", name, type(exc).__name__, exc)
        return {"tool": name, "vector": VECTOR, "status": "failed", "error": f"{type(exc).__name__}: {exc}"}


async def run(ctx: ReconContext) -> dict[str, Any]:
    max_domains = int(ctx.config.get("domain.max_domains", 3))
    from ..util import candidate_domains

    base_domains = candidate_domains(ctx.target, max_count=None)
    discoveries: list[dict[str, str]] = []
    try:
        discoveries = await _safe("domain_google", discover_from_google(ctx), ctx)  # type: ignore[assignment]
        if not isinstance(discoveries, list):
            discoveries = []
    except Exception as exc:
        ctx.log(VECTOR, "warning", "domain discovery failed: %s", exc)
        discoveries = []
    candidates = dedupe(base_domains + [d["domain"] for d in discoveries if isinstance(d, dict) and d.get("domain")])
    if not candidates:
        skip_tool(ctx, vector=VECTOR, tool="theHarvester", reason="no candidate domains from target name/employer/emails/urls")
        skip_tool(ctx, vector=VECTOR, tool="recon-ng", reason="no candidate domains from target name/employer/emails/urls")
        data = {
            "vector": VECTOR, "status": "skipped", "reason": "no candidate domains",
            "domains": [], "emails": [], "hosts": [], "ips": [], "urls": [],
            "discoveries": [], "generated_at": utc_now_iso(),
        }
        ctx.write_json(VECTOR, "combined", data)
        return data

    selected = candidates[:max_domains]
    ctx.write_json(VECTOR, "domains", {"domains": selected, "base_domains": base_domains, "discoveries": discoveries})
    harvester, recon = await asyncio.gather(
        _safe("theHarvester", run_theharvester(ctx, selected), ctx),
        _safe("recon-ng", run_recon_ng(ctx, selected), ctx),
    )

    for disc in discoveries:
        if isinstance(disc, dict) and disc.get("domain"):
            ctx.add_finding(
                vector=VECTOR, tool="google_search", kind="domain",
                value=disc["domain"], url=disc.get("url"),
                confidence=0.50, reason="Domain appeared in Google results for full_name + employer query",
                details=disc,
            )
    for run_item in harvester.get("runs", []):
        domain = run_item.get("domain")
        for email in run_item.get("emails", []):
            ctx.add_finding(
                vector=VECTOR, tool="theHarvester", kind="harvested_email", value=email,
                confidence=0.72, reason=f"theHarvester ({harvester.get('sources')}) result for {domain}",
                details={"domain": domain, "sources": harvester.get("sources")},
            )
        for host in run_item.get("hosts", []):
            ctx.add_finding(
                vector=VECTOR, tool="theHarvester", kind="domain", value=host,
                confidence=0.74, reason=f"theHarvester host for {domain}",
                details={"domain": domain, "ip": (run_item.get("host_ips") or {}).get(host)},
            )
    for host in recon.get("hosts", []):
        ctx.add_finding(
            vector=VECTOR, tool="recon-ng", kind="domain", value=host,
            confidence=0.65, reason=f"recon-ng host for {recon.get('domain')}",
            details={"domain": recon.get("domain"), "workspace": recon.get("workspace")},
        )
    for email in recon.get("emails", []):
        ctx.add_finding(
            vector=VECTOR, tool="recon-ng", kind="harvested_email", value=email,
            confidence=0.65, reason=f"recon-ng email for {recon.get('domain')}",
            details={"domain": recon.get("domain")},
        )

    all_hosts = dedupe(harvester.get("hosts", []) + recon.get("hosts", []), lower=True)
    all_emails = dedupe(harvester.get("emails", []) + recon.get("emails", []), lower=True)
    tool_statuses = [harvester.get("status"), recon.get("status")]
    if "ok" in tool_statuses or discoveries:
        overall = "ok"
    elif tool_statuses and all(s == "skipped" for s in tool_statuses):
        overall = "skipped"
    else:
        overall = "failed"
    data = {
        "vector": VECTOR,
        "status": overall,
        "domains": selected,
        "discoveries": discoveries,
        "emails": all_emails,
        "hosts": all_hosts,
        "ips": harvester.get("ips", []),
        "urls": harvester.get("urls", []),
        "tools": {
            "theHarvester": {"status": harvester.get("status"), "emails": len(harvester.get("emails", [])), "hosts": len(harvester.get("hosts", []))},
            "recon-ng": {"status": recon.get("status"), "hosts": len(recon.get("hosts", [])), "emails": len(recon.get("emails", []))},
        },
        "generated_at": utc_now_iso(),
    }
    ctx.write_json(VECTOR, "combined", data)
    ctx.log(VECTOR, "info", "domain vector complete: %s", data["tools"])
    return data
