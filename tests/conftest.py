"""Test fixtures: local HTTP server, fake CLI shims, and a sample project rooted in tmp_path."""

from __future__ import annotations

import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Local HTTP server for profile pages, site downloads, and avatars
# ---------------------------------------------------------------------------
PROFILE_GITHUB = """<!doctype html>
<html><head>
<title>Ada Example (ada_example) · GitHub</title>
<meta property="og:title" content="Ada Example (ada_example) - GitHub">
<meta property="og:description" content="Bio: OSINT researcher and engineer">
<meta property="og:image" content="{base}/avatar.png">
</head><body>
<span class="p-name">Ada Lovelace Example</span>
<div class="p-note">Researcher building analytical engines.</div>
<a href="/followers">123 followers</a>
<span>Joined March 4, 2015</span>
</body></html>
"""

PROFILE_EXAMPLE = """<!doctype html>
<html><head>
<title>Ada on Example Site</title>
<meta property="og:image" content="/avatar2.png">
</head><body>
<div class="bio">Analytical engine enthusiast</div>
<span>Joined 2018-06-01</span>
</body></html>
"""

PAGE_HTML = """<html><head><title>Ada page</title></head><body>author: ada.example@example.com</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    base = ""
    docs_dir: Path | None = None

    def log_message(self, fmt: str, *args: Any) -> None:  # silence test server
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/github/ada_example":
            body, ctype = PROFILE_GITHUB.format(base=self.base).encode(), "text/html; charset=utf-8"
        elif self.path == "/example/ada_example":
            body, ctype = PROFILE_EXAMPLE.encode(), "text/html; charset=utf-8"
        elif self.path == "/page.html":
            body, ctype = PAGE_HTML.encode(), "text/html; charset=utf-8"
        elif self.path in ("/avatar.png", "/avatar2.png"):
            body, ctype = b"\x89PNG\r\n\x1a\n" + b"0" * 32, "image/png"
        elif self.path in ("/report.pdf", "/memo.docx") and self.docs_dir is not None:
            body = (self.docs_dir / self.path.lstrip("/")).read_bytes()
            ctype = "application/pdf" if self.path.endswith(".pdf") else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "TestServer/1.0")
        self.send_header("X-Powered-By", "TestPHP/8.2")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def http_base(tmp_path: Path) -> str:
    docs_dir = tmp_path / "served_docs"
    make_fixture_docs(docs_dir)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    _Handler.base = base
    _Handler.docs_dir = docs_dir
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()
        _Handler.docs_dir = None


# ---------------------------------------------------------------------------
# Minimal PDF / DOCX fixtures
# ---------------------------------------------------------------------------
def make_minimal_pdf(path: Path, lines: list[str], author: str = "Ada Lovelace Example") -> None:
    ops = ["BT", "/F1 12 Tf", "72 720 Td"]
    for line in lines:
        esc = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        ops.append(f"({esc}) Tj")
        ops.append("0 -18 Td")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        f"<< /Author ({author}) /Title (Test Document) /CreationDate (D:20200102030405Z) >>".encode(),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for index, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 6 0 R >>\n"
        f"startxref\n{xref}\n%%EOF\n"
    ).encode()
    path.write_bytes(bytes(out))


def make_fixture_docs(docs_dir: Path) -> None:
    docs_dir.mkdir(parents=True, exist_ok=True)
    make_minimal_pdf(
        docs_dir / "report.pdf",
        [
            "Quarterly Report",
            "Prepared by: Ada Lovelace Example",
            "Contact: ada.leak@example.com or +1 415 555 0100",
        ],
    )
    import docx

    document = docx.Document()
    document.core_properties.author = "Ada Lovelace Example"
    document.add_paragraph("Memo for Analytical Engines Ltd")
    document.add_paragraph("Reach the analyst at memo.contact@example.com")
    document.add_paragraph("Prepared by: Grace Hopper Example")
    document.save(str(docs_dir / "memo.docx"))


# ---------------------------------------------------------------------------
# Fake CLI shims
# ---------------------------------------------------------------------------
SHIMS: dict[str, str] = {
    "sherlock": """
print("[*] Checking 2 sites")
print("[+] GitHub: {base}/github/ada_example")
print("[+] Example Site: {base}/example/ada_example")
""",
    "maigret": """
out = args[args.index("-fo") + 1]
os.makedirs(out, exist_ok=True)
payload = {{"sites": [
    {{"sitename": "GitHub", "url_user": "{base}/github/ada_example",
      "status": {{"status": "Claimed", "ids": {{"fullname": "Ada Lovelace Example"}}, "confidence": "high"}}}},
    {{"sitename": "Example Site", "url_user": "{base}/example/ada_example",
      "status": {{"status": "Claimed", "ids": {{}}, "confidence": "medium"}}}},
]}}
open(os.path.join(out, "report.json"), "w").write(json.dumps(payload))
print("Maigret report written")
""",
    "holehe": """
print("[*] Checking 3 sites")
print("[+] github.com")
print("[+] gitlab.com")
print("[-] twitter.com")
""",
    "h8mail": """
if "-j" in args:
    j = args[args.index("-j") + 1]
    payload = {{"targets": [{{"target": "ada.example@example.com", "pwn_num": 1, "data": [[
        "SOURCE:hibp", "Breach:ExampleBreach", "Password:SuperSecret123", "URL:https://example.com/breach"
    ]]}}]}}
    open(j, "w").write(json.dumps(payload))
print("Found breach: ExampleBreach Password: SuperSecret123 URL: https://example.com/breach")
""",
    "emailrep": """
ctr = "{workdir}/emailrep.count"
n = int(open(ctr).read()) if os.path.exists(ctr) else 0
n += 1
open(ctr, "w").write(str(n))
if n == 1:
    sys.stderr.write("temporary emailrep failure\\n")
    sys.exit(1)
print(json.dumps({{"email": "ada.example@example.com", "reputation": "high", "suspicious": False,
    "references": 3, "details": {{"credentials_leaked": True, "data_breach": True, "profiles": ["github"]}},
    "summary": "high reputation"}}))
""",
    "phoneinfoga": """
print("┌──────────────────────────┐")
print("│ Number: +14155550100     │")
print("│ Country: United States   │")
print("│ Carrier: Example Mobile  │")
print("│ Line type: Mobile        │")
print("└──────────────────────────┘")
""",
    "theHarvester": """
base_arg = args[args.index("-f") + 1]
payload = {{"emails": ["ada@example.com", "ceo@example.com"],
           "hosts": ["mail.example.com", "vpn.example.com"],
           "ips": ["93.184.216.34"]}}
open(base_arg + ".json", "w").write(json.dumps(payload))
print("[*] Emails found:")
print("-----------------")
print("ada@example.com")
print("ceo@example.com")
print("[*] Hosts found:")
print("-----------------")
print("mail.example.com:93.184.216.34")
print("vpn.example.com:93.184.216.34")
""",
    "recon-ng": """
print("mail.example.com")
print("vpn.example.com")
print("contact@example.com")
""",
    "ghunt": """
if "--json" in args:
    path = args[args.index("--json") + 1]
    payload = {{"email": "ada.example@example.com",
               "profile": {{"name": "Ada Lovelace Example", "profile_picture": "https://example.com/ghunt-avatar.jpg",
                            "description": "Engine analyst"}},
               "gaia_id": "1234567890", "services": [{{"name": "YouTube"}}]}}
    open(path, "w").write(json.dumps(payload))
print("GHunt scan complete")
""",
    "mosint": """
print(json.dumps({{"email": "ada.example@example.com",
    "breaches": [{{"name": "ExampleBreach", "date": "2020-01-15", "description": "leaked credentials"}}],
    "names": ["Ada Lovelace Example"], "services": ["github.com"],
    "urls": ["https://github.com/ada_example"]}}))
""",
    "spiderfoot": """
mods = args[args.index("-m") + 1] if "-m" in args else ""
target = args[args.index("-s") + 1] if "-s" in args else ""
print(json.dumps({{"type": "EMAILADDR", "data": "sf-" + target.replace("@", "_") + "@example.com", "module": mods.split(",")[0]}}))
print(json.dumps({{"type": "DOMAIN_NAME", "data": "sf.example.com", "module": mods.split(",")[0]}}))
print(json.dumps({{"type": "SOCIAL_MEDIA", "data": "https://social.example.com/ada", "module": mods.split(",")[0]}}))
""",
    "exiftool": """
print("[EXIF]          Artist                          : Ada Lovelace Example")
print("[XMP]           Creator                         : ada.example@example.com")
print("[File]          FileSize                        : 1234")
""",
    "strings": """
print("author: ada.example@example.com")
print("unrelated binary noise")
print("user=ada_example")
""",
    "curl": """
print("HTTP/1.1 200 OK")
print("Server: TestServer/1.0")
print("X-Powered-By: TestPHP/8.2")
print("Location: https://example.com/")
print("")
""",
    "waybackpy": """
print("Archive URL: https://web.archive.org/web/20240102030405/https://example.com/page.html")
""",
    "trufflehog": """
print(json.dumps({{"DetectorName": "AWS", "Verified": True, "Raw": "AKIAIOSFODNN7EXAMPLE",
                   "SourceMetadata": {{"Data": {{"Filesystem": {{"file": "page.html", "line": 3}}}}}}}}))
""",
    "metagoofil": """
out = args[args.index("-o") + 1]
os.makedirs(out, exist_ok=True)
src = "{docs_dir}"
for name in os.listdir(src):
    shutil.copyfile(os.path.join(src, name), os.path.join(out, name))
print("http://example.com/files/report.pdf")
""",
}

SHIM_HEADER = """#!/usr/bin/env python3
import json, os, shutil, sys
args = sys.argv[1:]
"""


def _write_shims(shim_dir: Path, base: str, workdir: Path, docs_dir: Path) -> dict[str, str]:
    shim_dir.mkdir(parents=True, exist_ok=True)
    tools: dict[str, str] = {}
    for name, body in SHIMS.items():
        script = shim_dir / name.replace("-", "_")
        script.write_text(
            SHIM_HEADER + body.format(base=base, workdir=workdir.as_posix(), docs_dir=docs_dir.as_posix()),
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        tools[name] = str(script)
    return tools


def project_config(tools: dict[str, str], *, shim_enabled: bool = True) -> dict[str, Any]:
    return {
        "rate_limit": {"requests_per_second": 50},
        "concurrency": 4,
        "retries": {"count": 1, "backoff_seconds": 0},
        "timeouts": {"tool_seconds": 20, "http_seconds": 5, "smtp_seconds": 2},
        "api_keys": {"hibp": "test-hibp-key" if shim_enabled else ""},
        "tools": tools if shim_enabled else {name: f"missing_{name}_binary" for name in tools},
        "smtp_verify": {"enabled": False},
        "google_dorks": {"enabled": False},
        "domain": {"use_google": False, "use_recon_ng": True, "max_domains": 2},
        "reverse_image": {"enabled": False},
        "sites": {"download": True, "max_urls": 5, "wayback_enabled": True, "trufflehog_enabled": True},
        "documents": {"enabled": True, "max_domains": 2, "max_docs": 10},
        "username": {"max_hits": 10},
        # HTTP fallback keeps the default test run deterministic; the Playwright path has its own test.
        "profile_enrichment": {"enabled": False, "fallback_http": True, "max_hits": 10, "timeout_seconds": 15},
    }


@pytest.fixture()
def workspace(tmp_path: Path, http_base: str) -> dict[str, Any]:
    proj = tmp_path / "proj"
    (proj / "logs").mkdir(parents=True)
    docs_dir = tmp_path / "fixture_docs"
    make_fixture_docs(docs_dir)
    tools = _write_shims(tmp_path / "shims", http_base, tmp_path, docs_dir)
    target = {
        "full_name": "Ada Lovelace Example",
        "known_emails": ["ada.example@example.com"],
        "known_usernames": ["ada_example"],
        "known_phones": ["+14155550100"],
        "known_urls": [f"{http_base}/page.html", f"{http_base}/report.pdf"],
        "city": "London",
        "employer": "Analytical Engines Ltd",
        "dob": "1990-12-10",
    }
    target_path = proj / "target.json"
    target_path.write_text(json.dumps(target), encoding="utf-8")
    config_path = proj / "config.yaml"
    config_path.write_text(yaml.safe_dump(project_config(tools)), encoding="utf-8")
    return {
        "proj": proj,
        "root": ROOT,
        "http_base": http_base,
        "tools": tools,
        "target": target,
        "config": config_path,
        "target_path": target_path,
        "docs_dir": docs_dir,
        "tmp": tmp_path,
    }


def build_context(root: Path, *, overrides: dict[str, Any] | None = None, target: dict[str, Any] | None = None):
    """Build a real ReconContext + Database under `root` for unit tests."""
    from osint.config import Config, deep_merge
    from osint.config import DEFAULT_CONFIG
    from osint.db import Database
    from osint.ratelimit import RateLimiter
    from osint.runner import ReconContext
    from osint.target import Target
    from osint.util import utc_now_iso

    root.mkdir(parents=True, exist_ok=True)
    cfg = Config(deep_merge(DEFAULT_CONFIG, overrides or {}))
    tgt = Target(**{**(target or {}), "raw": target or {}})
    db = Database(root / "results.sqlite")
    run_id = "run-test"
    db.create_run(run_id, utc_now_iso(), tgt.as_dict(), {})
    ctx = ReconContext(root=root, target=tgt, config=cfg, db=db, run_id=run_id, rate_limiter=RateLimiter(10000))
    return ctx, db
