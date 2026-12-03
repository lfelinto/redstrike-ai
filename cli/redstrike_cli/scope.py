"""Scope projection + checks.

scope.yaml is the signed canonical authorization record. The launcher derives a
machine-readable runtime/scope.json from it (re-derived on every `run`, so the YAML
stays the single edit surface) which the PreToolUse scope gate consumes. Keeping the
gate on JSON means the enforcement path is stdlib-only and never parses YAML live.
"""
from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Any

from . import yamlio


def _to_iso(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, _dt.datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=_dt.timezone.utc)
        return v.astimezone(_dt.timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(v, _dt.date):
        return v.isoformat()
    return str(v)


def parse_iso(s: str) -> _dt.datetime | None:
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    try:
        d = _dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d


def _strlist(v: Any) -> list[str]:
    if not v:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v if x is not None]
    return [str(v)]


def build_projection(scope_yaml: dict) -> dict:
    ins = scope_yaml.get("in_scope", {}) or {}
    out = scope_yaml.get("out_of_scope", {}) or {}
    win = scope_yaml.get("window", {}) or {}
    oob = scope_yaml.get("oob", {}) or {}
    passive = scope_yaml.get("passive_reach", {}) or {}
    proj = {
        "engagement": str(scope_yaml.get("engagement", "")),
        "authorized_by": str(scope_yaml.get("authorized_by", "")),
        "window": {"start": _to_iso(win.get("start")), "end": _to_iso(win.get("end"))},
        "in_scope": {
            "domains": _strlist(ins.get("domains")),
            "cidrs": _strlist(ins.get("cidrs")),
            "urls": _strlist(ins.get("urls")),
        },
        "out_of_scope": {
            "domains": _strlist(out.get("domains")),
            "cidrs": _strlist(out.get("cidrs")),
            "urls": _strlist(out.get("urls")),
        },
        # Third-party anchors that are CTI-EVIDENCE, not exclusion: an incident-response engagement
        # (scope rule `passive_reach`) may READ these (RDAP/DNS/CT/Shodan) without a port scan.
        # Emitted only when declared, so an ordinary pentest projection is byte-identical.
        **(
            {"passive_reach": {"domains": _strlist(passive.get("domains")),
                               "cidrs": _strlist(passive.get("cidrs"))}}
            if (passive.get("domains") or passive.get("cidrs")) else {}
        ),
        "rules": scope_yaml.get("rules", {}) or {},
        "oob": {"collaborator": str(oob.get("collaborator", ""))},
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "scope.yaml",
    }
    # Mission marker (optional): a bug-bounty engagement sets `mission: bug-bounty` in scope.yaml so the
    # runtime projection carries it. The never-submit gate reads this (or a program_scope.json) to scope
    # itself to BUG-BOUNTY ONLY — a pentest has no mission marker and the gate NO-OPs there. Emitted only
    # when present, so a pentest's projection is byte-identical to before.
    mission = scope_yaml.get("mission")
    if mission:
        proj["mission"] = str(mission)
    # Fail-closed containment preflight (opt-in): `rules.require_confinement` makes an AUTONOMOUS run
    # REFUSE to launch where OS network confinement is not live, unless the operator records an explicit
    # `--allow-no-sandbox` override. Surfaced as a top-level projection bool (mirrors `mission`) so the
    # console / served scope.json shows the requirement; the launcher's containment preflight reads it
    # (or the `REDSTRIKE_REQUIRE_SANDBOX` env override). The full `rules` dict is carried above too, so
    # the rule rides along either way. Emitted only when set, so a run that does not opt in is unchanged.
    rules = scope_yaml.get("rules", {}) or {}
    if rules.get("require_confinement"):
        proj["require_confinement"] = True
    # Enablement declaration (optional, opt-in): the operator-declared capabilities available THIS
    # engagement (a 2nd/elevated identity, an OOB endpoint, a real browser, held-probe authorization).
    # ABSENT => the coverage enablement gate stays OFF (recall-safe: every class is still attempted,
    # byte-identical to before). PRESENT => the launcher auto-passes it to `coverage.py --plan
    # --enablements`, so a class that REQUIRES a capability not available here is honestly marked
    # blocked:needs-enablement (surface preserved, re-drivable the moment it lands) instead of a shallow
    # false-clean. Emitted only when declared, so a run that doesn't opt in is unchanged.
    en = scope_yaml.get("enablements")
    if isinstance(en, dict) and en:
        proj["enablements"] = {
            "identity_b": bool(en.get("identity_b")),
            "oob": bool(en.get("oob")),
            "browser": bool(en.get("browser")),
            "held_probe": bool(en.get("held_probe")),
        }
    # White-box source audit: carry the `source:` block into the runtime projection so the engine
    # (and the console's served scope.json) sees the source grant. Keyed `source_repo` so it never
    # collides with the existing `source: "scope.yaml"` provenance string above.
    src = scope_yaml.get("source")
    if isinstance(src, dict) and src:
        proj["source_repo"] = {
            "repo_url": str(src.get("repo_url", "")),
            "local_path": str(src.get("local_path", "")),
            "commit": str(src.get("commit", "")),
            "branch": str(src.get("branch", "")),
        }
    # Engagement OBJECTIVES (optional, opt-in): the client's STATED questions this assessment must answer
    # ("is customer PII reachable?", "can an unauth user take over an account?"). A completion axis ORTHOGONAL
    # to vuln-class coverage — redstrike can run every class, clear the coverage ledger, and still never
    # answer the stated question. Each objective is {id, question, maps_to?}; the completion gate requires
    # each to be answered (a mapped accepted finding OR a receipt-backed negative) or raises an open-proof-gap.
    # SACRED: objectives are ADDITIVE ASSERTS ONLY — they can only ADD an open-proof-gap, never narrow the
    # hunt, skip a class, or lower the recall floor. Emitted ONLY when declared (mirrors mission /
    # require_confinement), so a pentest without objectives is byte-identical to before.
    objectives = scope_yaml.get("objectives")
    if isinstance(objectives, list) and objectives:
        proj_objs = []
        for o in objectives:
            if not isinstance(o, dict):
                continue
            oid = str(o.get("id", "")).strip()
            if not oid:
                continue
            entry = {"id": oid, "question": str(o.get("question", ""))}
            if o.get("maps_to"):
                entry["maps_to"] = _strlist(o.get("maps_to"))
            proj_objs.append(entry)
        if proj_objs:
            proj["objectives"] = proj_objs
    return proj


def derive_scope_json(scope_yaml_path: str | Path, out_json_path: str | Path) -> dict:
    data = yamlio.load(scope_yaml_path)
    proj = build_projection(data)
    Path(out_json_path).write_text(json.dumps(proj, indent=2) + "\n", encoding="utf-8")
    return proj


def window_open(scope: dict, now: _dt.datetime | None = None) -> tuple[bool, str]:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    win = scope.get("window", {}) or {}
    start, end = parse_iso(win.get("start", "")), parse_iso(win.get("end", ""))
    if start is None or end is None:
        return False, "engagement window is missing or unparseable"
    if now < start:
        return False, f"engagement window has not opened yet (starts {win.get('start')})"
    if now > end:
        return False, f"engagement window has closed (ended {win.get('end')})"
    return True, "window open"


def is_complete(scope: dict) -> tuple[bool, list[str]]:
    """A scope is launchable only if authorization + a target + a window are present."""
    problems = []
    if not scope.get("authorized_by") or scope["authorized_by"].startswith("<"):
        problems.append("authorized_by is not filled in")
    ins = scope.get("in_scope", {}) or {}
    if not (ins.get("domains") or ins.get("cidrs") or ins.get("urls")):
        problems.append("in_scope has no domains/cidrs/urls")
    win = scope.get("window", {}) or {}
    if not win.get("start") or not win.get("end"):
        problems.append("window.start/end missing")
    return (not problems), problems


def summary_lines(scope: dict) -> list[str]:
    ins = scope.get("in_scope", {}) or {}
    out = scope.get("out_of_scope", {}) or {}
    in_count = len(ins.get("domains", [])) + len(ins.get("cidrs", [])) + len(ins.get("urls", []))
    out_count = len(out.get("domains", [])) + len(out.get("cidrs", []))
    rules = scope.get("rules", {}) or {}
    phases = ", ".join(rules.get("approval_required_phases", []) or []) or "none"
    return [
        f"engagement : {scope.get('engagement', '?')}",
        f"authz      : {scope.get('authorized_by', '?')}",
        f"window     : {scope.get('window', {}).get('start', '?')} .. {scope.get('window', {}).get('end', '?')}",
        f"in-scope   : {in_count} target(s)  ({', '.join(ins.get('domains', [])[:4]) or '—'})",
        f"excludes   : {out_count}",
        f"rules      : no_dos={rules.get('no_dos', True)} rate={rules.get('rate_limit_rps', '?')}rps "
        f"approval=[{phases}]",
    ]
