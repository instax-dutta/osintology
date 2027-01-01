"""Document extraction: metagoofil on domains, then PDF/DOCX parsing and entity regexes."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any

from ..runner import ReconContext, skip_tool
from ..util import (
    candidate_domains,
    dedupe,
    extract_emails,
    extract_phones,
    safe_slug,
    truncate,
    utc_now_iso,
)

VECTOR = "documents"
SITE_PARSE_SUFFIXES = {".pdf", ".docx"}

NAME_LABEL_RE = re.compile(
    r"(?i)\b(?:name|author|prepared by|submitted by|contact person|owner|created by)\s*[:\-]\s*"
    r"([A-Z][a-z]+(?:\s+[A-Z][a-z.'-]+){1,3})"
)
PERSON_RE = re.compile(r"^[A-Z][a-z]+(?:\s+[A-Z][a-z.'-]+){1,3}$")
METADATA_NAME_KEYS = ("author", "creator", "last_modified_by", "lastModifiedBy", "manager", "company")


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


# ---------------------------------------------------------------------------
# metagoofil
# ---------------------------------------------------------------------------
def parse_metagoofil(text: str, out_dir: Path) -> dict[str, Any]:
    """Collect downloaded files and any URLs mentioned in stdout."""
    files: list[str] = []
    if out_dir.exists():
        for path in sorted(out_dir.rglob("*")):
            if path.is_file():
                files.append(str(path))
    urls = dedupe(re.findall(r"https?://[^\s\"'<>]+", text or ""))
    return {"files": files, "urls": urls}


async def run_metagoofil(ctx: ReconContext, domains: list[str]) -> dict[str, Any]:
    if not domains:
        return skip_tool(ctx, vector=VECTOR, tool="metagoofil", reason="no discovered domains")
    cmd = ctx.tool("metagoofil")
    limit = int(ctx.config.get("documents.metagoofil_limit", 25))
    num_files = int(ctx.config.get("documents.metagoofil_files", 10))
    root = ctx.out_dir / VECTOR / "metagoofil"
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    runs: list[dict[str, Any]] = []
    statuses: list[str] = []
    for domain in domains:
        out_dir = root / safe_slug(domain)
        out_dir.mkdir(parents=True, exist_ok=True)
        argv = [
            cmd, "-d", domain, "-t", "pdf,doc,docx,xls,xlsx,ppt,pptx",
            "-l", str(limit), "-n", str(num_files), "-o", str(out_dir),
        ]
        res = await ctx.run_command("metagoofil", argv, vector=VECTOR, timeout=420)
        statuses.append(res.status)
        parsed = parse_metagoofil(res.stdout, out_dir) if res.stdout else {"files": [], "urls": []}
        if res.status == "ok":
            # also scan out_dir even when stdout was empty
            parsed = parse_metagoofil(res.stdout, out_dir)
        files = [ctx.rel(Path(p)) for p in parsed["files"]]
        runs.append(
            {
                "domain": domain, "status": res.status, "error": res.error,
                "output_dir": ctx.rel(out_dir), "files": files, "urls": parsed["urls"],
            }
        )
        ctx.log(VECTOR, "info", "metagoofil domain=%s status=%s files=%d", domain, res.status, len(files))
        if res.status == "skipped":
            break
    status = "ok" if "ok" in statuses else ("skipped" if statuses and all(s == "skipped" for s in statuses) else "failed")
    data = {"tool": "metagoofil", "vector": VECTOR, "status": status, "runs": runs}
    ctx.write_json(VECTOR, "metagoofil", data)
    return data


# ---------------------------------------------------------------------------
# PDF / DOCX parsing
# ---------------------------------------------------------------------------
def _clean_meta_value(value: Any) -> str | None:
    if value is None:
        return None
    text = re.sub(r"\s+", " ", str(value)).strip()
    return truncate(text, 300) or None


def _clean_metadata(raw: dict[str, Any]) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for key, value in (raw or {}).items():
        if isinstance(value, (str, int, float)) or value is None:
            # pdfplumber gives datetime objects; stringify safely
            text = _clean_meta_value(value)
            if text:
                cleaned[str(key)] = text
        else:
            text = _clean_meta_value(value)
            if text:
                cleaned[str(key)] = text
    return cleaned


def parse_pdf_file(path: Path, *, max_pages: int) -> dict[str, Any]:
    import pdfplumber

    texts: list[str] = []
    metadata: dict[str, Any] = {}
    page_count = 0
    with pdfplumber.open(str(path)) as pdf:
        metadata = _clean_metadata(pdf.metadata or {})
        pages = pdf.pages
        page_count = len(pages)
        for page in pages[:max_pages]:
            try:
                texts.append(page.extract_text() or "")
            except Exception:
                texts.append("")
    return {"text": "\n".join(texts), "metadata": metadata, "pages": page_count, "parsed_pages": min(page_count, max_pages)}


def parse_docx_file(path: Path) -> dict[str, Any]:
    import docx

    document = docx.Document(str(path))
    parts = [p.text for p in document.paragraphs if p.text]
    for table in document.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text:
                    parts.append(cell.text)
    props = document.core_properties
    metadata_raw = {
        "author": props.author,
        "category": props.category,
        "comments": props.comments,
        "created": props.created.isoformat() if props.created else None,
        "identifier": props.identifier,
        "keywords": props.keywords,
        "language": props.language,
        "last_modified_by": props.last_modified_by,
        "modified": props.modified.isoformat() if props.modified else None,
        "subject": props.subject,
        "title": props.title,
        "revision": props.revision,
    }
    return {"text": "\n".join(parts), "metadata": _clean_metadata(metadata_raw), "pages": None, "parsed_pages": None}


def extract_names(text: str, metadata: dict[str, str], target_name: str | None) -> list[str]:
    names: list[str] = []
    if target_name and target_name.lower() in (text or "").lower():
        names.append(target_name)
    for key, value in metadata.items():
        low = key.lower()
        if any(token in low for token in ("author", "creator", "last_modified_by", "lastmodifiedby", "manager")):
            cleaned = value.strip(" ;,")
            if 2 <= len(cleaned) <= 80 and re.search(r"[A-Za-z]", cleaned) and "@" not in cleaned and not re.search(r"\d{3,}", cleaned):
                names.append(cleaned)
    for match in NAME_LABEL_RE.finditer(text or ""):
        names.append(match.group(1).strip())
    # Bare Title-Case person names in text, conservative: skip lines that look like addresses/orgs.
    for line in (text or "").splitlines():
        stripped = line.strip(" -•\t")
        if PERSON_RE.match(stripped) and len(stripped) <= 50:
            names.append(stripped)
    return dedupe([n for n in names if n and len(n) <= 80], lower=True)[:20]


def analyze_document(
    path: Path,
    *,
    max_pages: int,
    max_file_mb: float,
    target_name: str | None,
) -> dict[str, Any]:
    """Parse one PDF/DOCX and return entity-extraction result. Never raises for format errors."""
    result: dict[str, Any] = {
        "filename": path.name, "type": path.suffix.lower().lstrip("."), "status": "parsed",
        "error": None, "size": None, "sha256": None, "pages": None, "parsed_pages": None,
        "metadata": {}, "text_length": 0, "text_excerpt": None,
        "emails": [], "phones": [], "names": [],
    }
    try:
        size = path.stat().st_size
        result["size"] = size
        if size > max_file_mb * 1024 * 1024:
            result["status"] = "skipped"
            result["error"] = f"file larger than max_file_mb={max_file_mb:g}"
            return result
        result["sha256"] = _sha256_file(path)
        suffix = path.suffix.lower()
        if suffix == ".pdf":
            parsed = parse_pdf_file(path, max_pages=max_pages)
        elif suffix == ".docx":
            parsed = parse_docx_file(path)
        else:
            result["status"] = "skipped"
            result["error"] = f"unsupported file type: {suffix or 'none'}"
            return result
        text = parsed.get("text") or ""
        metadata = parsed.get("metadata") or {}
        result["metadata"] = metadata
        result["pages"] = parsed.get("pages")
        result["parsed_pages"] = parsed.get("parsed_pages")
        result["text_length"] = len(text)
        result["text_excerpt"] = truncate(text, 600) or None
        emails = extract_emails(text)
        for value in metadata.values():
            for email in extract_emails(value):
                if email not in emails:
                    emails.append(email)
        result["emails"] = dedupe(emails, lower=True)[:50]
        result["phones"] = extract_phones(text)[:30]
        result["names"] = extract_names(text, metadata, target_name)
    except Exception as exc:
        result["status"] = "error"
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


# ---------------------------------------------------------------------------
# Module entry point
# ---------------------------------------------------------------------------
def _site_download_map(ctx: ReconContext) -> tuple[list[dict[str, str]], dict[str, str]]:
    """Return (docs downloaded from sites, path->source_url map)."""
    manifest_path = ctx.out_dir / "sites" / "downloads.json"
    docs: list[dict[str, str]] = []
    url_by_path: dict[str, str] = {}
    if not manifest_path.exists():
        return docs, url_by_path
    try:
        items = json.loads(manifest_path.read_text(encoding="utf-8")).get("downloads") or []
    except (OSError, json.JSONDecodeError, TypeError):
        return docs, url_by_path
    for item in items:
        if not isinstance(item, dict) or not item.get("downloaded") or not item.get("path"):
            continue
        url_by_path[str(item["path"])] = str(item.get("url") or "")
        path = (ctx.root / item["path"]).resolve()
        if path.exists() and path.suffix.lower() in SITE_PARSE_SUFFIXES:
            docs.append({"path": item["path"], "url": str(item.get("url") or ""), "origin": "sites"})
    return docs, url_by_path


async def run(ctx: ReconContext) -> dict[str, Any]:
    if not bool(ctx.config.get("documents.enabled", True)):
        skip_tool(ctx, vector=VECTOR, tool="metagoofil", reason="documents.enabled is false")
        data = {"vector": VECTOR, "status": "skipped", "reason": "disabled", "documents": [], "generated_at": utc_now_iso()}
        ctx.write_json(VECTOR, "documents", {"tool": "documents", "vector": VECTOR, "status": "skipped", "documents": []})
        ctx.write_json(VECTOR, "combined", data)
        return data

    domains: list[str] = []
    domain_combined = ctx.out_dir / "domain" / "combined.json"
    if domain_combined.exists():
        try:
            domains = list(json.loads(domain_combined.read_text(encoding="utf-8")).get("domains") or [])
        except (OSError, json.JSONDecodeError, TypeError):
            domains = []
    if not domains:
        domains = candidate_domains(ctx.target)
    domains = domains[: int(ctx.config.get("documents.max_domains", 3))]

    if not domains:
        skip_tool(ctx, vector=VECTOR, tool="metagoofil", reason="no discovered domains")
        metagoofil = {"tool": "metagoofil", "vector": VECTOR, "status": "skipped", "runs": []}
    else:
        try:
            metagoofil = await run_metagoofil(ctx, domains)
        except Exception as exc:
            ctx.log(VECTOR, "exception", "metagoofil crashed: %s: %s", type(exc).__name__, exc)
            metagoofil = {"tool": "metagoofil", "vector": VECTOR, "status": "failed", "error": str(exc), "runs": []}

    # Assemble candidate documents
    candidates: list[dict[str, str]] = []
    seen: set[str] = set()
    for run_item in metagoofil.get("runs", []):
        for rel_file in run_item.get("files", []):
            path = (ctx.root / rel_file).resolve()
            if path in seen or not path.exists() or path.suffix.lower() not in SITE_PARSE_SUFFIXES:
                continue
            seen.add(path)
            candidates.append({"path": rel_file, "url": None, "origin": f"metagoofil:{run_item.get('domain')}"})
    site_docs, _ = _site_download_map(ctx)
    for item in site_docs:
        path = (ctx.root / item["path"]).resolve()
        if path in seen:
            continue
        seen.add(path)
        candidates.append({"path": item["path"], "url": item.get("url"), "origin": "sites"})
    max_docs = int(ctx.config.get("documents.max_docs", 20))
    candidates = candidates[:max_docs]

    max_pages = int(ctx.config.get("documents.max_pages", 40))
    max_file_mb = float(ctx.config.get("documents.max_file_mb", 25))
    documents: list[dict[str, Any]] = []
    for item in candidates:
        abs_path = (ctx.root / item["path"]).resolve()
        parsed = await asyncio.to_thread(
            analyze_document, abs_path, max_pages=max_pages, max_file_mb=max_file_mb, target_name=ctx.target.full_name,
        )
        parsed.update({"file": item["path"], "url": item.get("url"), "origin": item.get("origin")})
        documents.append(parsed)
        ctx.log(
            VECTOR, "info", "document file=%s status=%s emails=%d phones=%d names=%d error=%s",
            item["path"], parsed.get("status"), len(parsed.get("emails", [])), len(parsed.get("phones", [])),
            len(parsed.get("names", [])), parsed.get("error"),
        )

    # Findings
    target_name_low = (ctx.target.full_name or "").lower()
    for doc in documents:
        if doc.get("status") != "parsed":
            continue
        origin = doc.get("origin") or ""
        via_metagoofil = origin.startswith("metagoofil")
        pages_part = f", {doc['pages']} pages" if doc.get("pages") else ""
        ctx.add_finding(
            vector=VECTOR, tool="metagoofil" if via_metagoofil else "site-download",
            kind="document",
            value=f"{doc['filename']} ({doc['type']}{pages_part}) - {origin}",
            url=doc.get("url"),
            confidence=0.80 if via_metagoofil else 0.85,
            reason="Document retrieved from a discovered domain via metagoofil" if via_metagoofil
            else "Document downloaded from a known URL",
            details={
                "file": doc["file"], "type": doc["type"], "pages": doc.get("pages"), "sha256": doc.get("sha256"),
                "metadata": doc.get("metadata"), "origin": origin,
            },
        )
        for email in doc.get("emails", []):
            ctx.add_finding(
                vector=VECTOR, tool="pdfplumber/python-docx", kind="document_entity", value=email,
                url=doc.get("url"), confidence=0.70,
                reason=f"Email extracted from {doc['filename']} text/metadata",
                details={"entity_type": "email", "file": doc["file"], "origin": origin},
            )
        for phone in doc.get("phones", []):
            ctx.add_finding(
                vector=VECTOR, tool="pdfplumber/python-docx", kind="document_entity", value=phone,
                url=doc.get("url"), confidence=0.55,
                reason=f"Phone-like string extracted from {doc['filename']} (heuristic)",
                details={"entity_type": "phone", "file": doc["file"], "origin": origin},
            )
        for name in doc.get("names", []):
            is_target = bool(target_name_low and name.strip().lower() == target_name_low)
            ctx.add_finding(
                vector=VECTOR, tool="pdfplumber/python-docx", kind="document_entity", value=name,
                url=doc.get("url"), confidence=0.78 if is_target else 0.55,
                reason=f"Target full name found in {doc['filename']}" if is_target
                else f"Name extracted from {doc['filename']} metadata/text (heuristic)",
                details={"entity_type": "name", "file": doc["file"], "origin": origin},
            )

    docs_status = "ok" if any(d.get("status") == "parsed" for d in documents) else ("failed" if documents else "skipped")
    docs_payload = {"tool": "documents", "vector": VECTOR, "status": docs_status, "documents": documents}
    ctx.write_json(VECTOR, "documents", docs_payload)
    data = {
        "vector": VECTOR,
        "status": docs_status if docs_status != "skipped" else metagoofil.get("status", "skipped"),
        "domains": domains,
        "documents_found": len(candidates),
        "documents_parsed": sum(1 for d in documents if d.get("status") == "parsed"),
        "tools": {
            "metagoofil": {"status": metagoofil.get("status"), "files": sum(len(r.get("files", [])) for r in metagoofil.get("runs", []))},
            "parser": {"status": docs_status, "documents": len(documents)},
        },
        "generated_at": utc_now_iso(),
    }
    ctx.write_json(VECTOR, "combined", data)
    ctx.log(VECTOR, "info", "documents vector complete: %s", data["tools"])
    return data
