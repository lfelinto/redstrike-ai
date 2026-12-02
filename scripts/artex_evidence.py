#!/usr/bin/env python3
"""Bind existing ARTEX traffic to a Redstrike claim. Default: local plan, no HTTP.

Requires patches/artex-redstrike-evidence.patch from pentest-arsenal on ARTEX.
No task, replay, retest, LLM call or finding-status update is requested.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from atomicio import atomic_write
from rs_http import _load_yaml, classify, host_of_url


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def origin(raw):
    u = urlsplit(raw)
    if u.scheme not in ("http", "https") or not u.hostname or u.username is not None or u.password is not None or u.fragment:
        raise ValueError("Use an explicit HTTP(S) URL without credentials or fragment")
    return u.scheme, u.hostname.lower(), u.port or (443 if u.scheme == "https" else 80)


def iso(value):
    value = value.isoformat() if hasattr(value, "isoformat") else str(value)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Capture window must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def plan(engagement, finding_id, findings_path, refs_path):
    eng = Path(engagement)
    scope = _load_yaml((eng / "scope.yaml").read_text())
    name = scope.get("engagement", eng.name)
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
        raise ValueError("Invalid engagement ID")
    if not re.fullmatch(r"RS-[0-9]{4}-[0-9]{3,}", finding_id):
        raise ValueError("Invalid finding ID")
    findings = json.loads(Path(findings_path).read_text())
    if isinstance(findings, dict):
        findings = findings.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Expected a findings array")
    matches = [f for f in findings if isinstance(f, dict) and f.get("id") == finding_id]
    if len(matches) != 1:
        raise ValueError("Finding ID must resolve exactly once")
    finding = matches[0]
    asset = finding["asset"]
    asset_origin = origin(asset)
    if classify(host_of_url(asset), scope) != "in":
        raise ValueError("Finding must explicitly match the engagement scope")
    if finding.get("severity") not in ("critical", "high", "medium", "low"):
        raise ValueError("This ARTEX bridge supports critical/high/medium/low findings")
    title = finding.get("title", "")
    if not isinstance(title, str) or not 4 <= len(title.encode()) <= 512 or "\0" in title:
        raise ValueError("Invalid finding title")
    window = scope.get("window", {})
    start, end = iso(window["start"]), iso(window["end"])
    if datetime.fromisoformat(start.replace("Z", "+00:00")) >= datetime.fromisoformat(end.replace("Z", "+00:00")):
        raise ValueError("Invalid capture window")
    manifest = json.loads(Path(refs_path).read_text())
    if not isinstance(manifest, dict) or set(manifest) != {"revision", "quotes", "refs"}:
        raise ValueError("Receipt manifest requires only revision, quotes and refs")
    revision, quotes, refs = (manifest[k] for k in ("revision", "quotes", "refs"))
    if type(revision) is not int or not 1 <= revision <= 1000000:
        raise ValueError("Revision must be a positive integer")
    if not isinstance(quotes, list) or not 1 <= len(quotes) <= 10 or any(
        not isinstance(q, str) or len(" ".join(q.split())) < 8 or len(q.encode()) > 1024 or "\0" in q for q in quotes
    ):
        raise ValueError("Require 1-10 evidence quotes of at least 8 meaningful characters")
    if not isinstance(refs, list) or not 2 <= len(refs) <= 20:
        raise ValueError("Require 2-20 existing traffic references")
    seen, roles = set(), set()
    for ref in refs:
        if not isinstance(ref, dict) or set(ref) != {"traffic_id", "role", "method", "url"}:
            raise ValueError("Each reference requires traffic_id, role, method and url")
        tid, role, method, url = (ref[k] for k in ("traffic_id", "role", "method", "url"))
        if not isinstance(tid, str) or not 1 <= len(tid.encode()) <= 128 or any(c in tid for c in "\0\r\n") or tid in seen:
            raise ValueError("Invalid or duplicate traffic ID")
        if role not in ("baseline", "proof", "verification", "supporting") or not isinstance(method, str) or not re.fullmatch("[A-Z]{1,20}", method):
            raise ValueError("Invalid role or HTTP method")
        if not isinstance(url, str) or len(url.encode()) > 8192 or origin(url) != asset_origin or classify(host_of_url(url), scope) != "in":
            raise ValueError("Evidence must use the same scoped origin as the finding")
        for excluded in scope.get("out_of_scope", {}).get("urls", []) or []:
            if url.startswith(excluded) or asset.startswith(excluded):
                raise ValueError("Evidence matches an explicitly excluded URL")
        seen.add(tid)
        roles.add(role)
    if "baseline" not in roles or not roles.intersection({"proof", "verification"}):
        raise ValueError("Distinct baseline and proof references are required")
    category = finding.get("category", {})
    if not isinstance(category, dict):
        raise ValueError("Invalid finding category")
    category = category.get("cwe") or category.get("wstg") or category.get("owasp") or "unclassified"
    if not isinstance(category, str) or len(category.encode()) > 128 or "\0" in category:
        raise ValueError("Invalid finding category")
    return dict(engagement=name, external_id=finding_id, revision=revision, title=title,
                asset=asset, severity=finding["severity"], category=category,
                claim_sha256=hashlib.sha256(canonical(finding)).hexdigest(),
                window_start=start, window_end=end, quotes=quotes, refs=refs)


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("ARTEX API redirects are refused; verify its configured origin")


def sync(manifest, api, token_file):
    u = urlsplit(api)
    origin(api)
    if u.path not in ("", "/") or u.query or (u.scheme == "http" and u.hostname not in ("127.0.0.1", "::1", "localhost")):
        raise ValueError("ARTEX API must be an HTTPS origin or an explicit loopback HTTP origin")
    token_path = Path(token_file)
    if os.name == "posix" and stat.S_IMODE(token_path.stat().st_mode) & 0o077:
        raise ValueError("ARTEX token file must be accessible only to its owner (chmod 600)")
    token = token_path.read_text().strip()
    if not token or any(c.isspace() for c in token):
        raise ValueError("Invalid ARTEX token file")
    request = Request(api.rstrip("/") + "/api/evidence/redstrike", data=canonical(manifest),
                      headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST")
    # The recording proxy carries TARGET traffic; never send API credentials through it.
    opener = build_opener(ProxyHandler({}), NoRedirects())
    try:
        with opener.open(request, timeout=20) as response:
            raw = response.read((1 << 20) + 1)
            if len(raw) > 1 << 20:
                raise ValueError("ARTEX receipt exceeds the size limit")
            receipt = json.loads(raw)
    except HTTPError as exc:
        raise ValueError(f"ARTEX returned HTTP {exc.code}; no automatic retry. Inspect the server, then resubmit the same manifest.") from None
    except URLError:
        raise ValueError("ARTEX response unavailable; import may have committed. Resubmit the same manifest to reconcile; never start a retest.") from None
    validate_receipt(manifest, receipt)
    return receipt


def validate_receipt(manifest, receipt):
    if not isinstance(receipt, dict) or receipt.get("schema") != "artex-external-evidence-v1":
        raise ValueError("Unexpected ARTEX receipt schema")
    for key in ("engagement", "external_id", "revision", "claim_sha256"):
        if receipt.get(key) != manifest[key]:
            raise ValueError("ARTEX receipt does not match the submitted claim")
    if receipt.get("semantic_review_required") is not True or receipt.get("trust_basis") != "artex-stored-traffic" or receipt.get("outcome") not in ("matched", "pending"):
        raise ValueError("ARTEX receipt must preserve the independent semantic review")
    for key in ("finding_id", "evidence_version", "imported_evidence_version"):
        if type(receipt.get(key)) is not int or receipt[key] < 1:
            raise ValueError("Invalid ARTEX finding or evidence version")
    if not isinstance(receipt.get("stale"), bool) or (receipt["outcome"] == "matched" and (receipt["stale"] or receipt["evidence_version"] != receipt["imported_evidence_version"])):
        raise ValueError("Stale evidence cannot be a matching receipt")
    snapshots = receipt.get("snapshots")
    if not isinstance(snapshots, list) or len(snapshots) != len(manifest["refs"]):
        raise ValueError("Incomplete snapshot receipt")
    expected = {r["traffic_id"]: r for r in manifest["refs"]}
    seen = set()
    for snap in snapshots:
        if not isinstance(snap, dict):
            raise ValueError("Invalid snapshot receipt")
        ref = expected.get(snap.get("traffic_id"))
        if ref is None or snap["traffic_id"] in seen or any(snap.get(k) != ref[k] for k in ("role", "method")):
            raise ValueError("Snapshot references do not match the declared evidence")
        for key in ("snapshot_id", "request_sha256", "response_sha256"):
            if not isinstance(snap.get(key), str) or not re.fullmatch("[a-f0-9]{64}", snap[key]):
                raise ValueError("Invalid snapshot hash")
        seen.add(snap["traffic_id"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--engagement", required=True, type=Path)
    ap.add_argument("--finding-id", required=True)
    ap.add_argument("--findings", type=Path, help="defaults to <engagement>/findings.json")
    ap.add_argument("--refs", required=True, type=Path)
    ap.add_argument("--sync", action="store_true", help="import/check existing evidence at ARTEX; never contacts the target")
    ap.add_argument("--api", help="ARTEX origin, e.g. http://127.0.0.1:8787")
    ap.add_argument("--token-file", type=Path, help="operator-owned ARTEX bearer token; never passed to agents")
    args = ap.parse_args(argv)
    os.umask(0o077)
    try:
        manifest = plan(args.engagement, args.finding_id, args.findings or args.engagement / "findings.json", args.refs)
        directory = args.engagement / "runtime" / "artex-evidence"
        stem = f"{args.finding_id}.v{manifest['revision']}"
        plan_path = directory / f"{stem}.plan.json"
        atomic_write(plan_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        if not args.sync:
            print(f"Local plan: {plan_path}. No HTTP request sent.")
            return 0
        if not args.api or not args.token_file:
            raise ValueError("--sync requires --api and --token-file")
        receipt = sync(manifest, args.api, args.token_file)
        receipt_path = directory / f"{stem}.receipt.json"
        atomic_write(receipt_path, json.dumps({"api": args.api, "checked_at": datetime.now(timezone.utc).isoformat(),
            "manifest_sha256": hashlib.sha256(canonical(manifest)).hexdigest(), "receipt": receipt}, indent=2) + "\n")
        print(f"Evidence {receipt['outcome']}: {receipt_path}. Semantic review remains required.")
        return 0 if receipt["outcome"] == "matched" else 2
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(f"ARTEX evidence bridge: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
