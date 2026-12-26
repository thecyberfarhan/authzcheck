"""Turning findings into output: the console, JSON, a Markdown appendix, and SARIF.

The console view leads with the coverage receipt -- how many checks ran and how many
could not be tested -- so a short run can never look like a clean bill of health.
SARIF is there so the same run drops straight into a CI code-scanning dashboard.
"""
import json

from . import __version__
from .evidence import VERDICTS

C = {"CONFIRMED": "\033[1;31m", "SUSPECTED": "\033[1;33m", "BLOCKED": "\033[1;32m",
     "NOT_TESTED": "\033[1;35m", "head": "\033[1;36m", "dim": "\033[2m", "0": "\033[0m"}
TYPE_LABEL = {"BOLA": "object-level (BOLA)", "BFLA": "function-level (BFLA)",
              "TAMPER": "parameter tampering", "STEP": "workflow step-skip"}


def _c(use, key, text):
    return f"{C[key]}{text}{C['0']}" if use else text


def _who(f):
    return "Anyone, unauthenticated," if f["attacker"] == "anonymous" else f["attacker"]


def _headline(f):
    d = f.get("detail", {})
    if f["type"] == "BOLA":
        tenant = " cross-tenant" if d.get("cross_tenant") else ""
        return (f"{_who(f)} read {f['victim']}'s object"
                f" (id {d.get('from')} -> {d.get('to')}){tenant}, HTTP {f['status']}")
    if f["type"] == "BFLA":
        return (f"{_who(f)} ({f['attacker_role']}) reached {d.get('privileged_operation')}"
                f" held by {d.get('held_by')}, HTTP {f['status']}")
    if f["type"] == "TAMPER":
        return (f"{f['attacker']} set {d.get('field')} = {d.get('to')} (was {d.get('from')})"
                f" and the server accepted it, HTTP {f['status']}")
    if f["type"] == "STEP":
        return (f"{f['attacker']} reached {d.get('reached')} on a fresh object"
                f" skipping {', '.join(d.get('skipped_steps', []))}, HTTP {f['status']}")
    return f"HTTP {f['status']}"


def counts(findings):
    c = {k: 0 for k in VERDICTS}
    for f in findings:
        c[f["verdict"]] += 1
    return c


def report(findings, coverage, use_color=False):
    n = counts(findings)
    out = []
    out.append(_c(use_color, "head", "\nauthzcheck - broken access control & business-logic audit"))
    out.append(f"  {coverage['principals']} identities, roles: {', '.join(coverage['roles'])}")
    out.append(f"  {coverage['total_checks']} checks ran: "
               f"{_c(use_color, 'CONFIRMED', str(n['CONFIRMED']) + ' confirmed')}, "
               f"{_c(use_color, 'SUSPECTED', str(n['SUSPECTED']) + ' suspected')}, "
               f"{_c(use_color, 'BLOCKED', str(n['BLOCKED']) + ' blocked')}"
               + (f", {_c(use_color, 'NOT_TESTED', str(n['NOT_TESTED']) + ' not tested')}"
                  if n["NOT_TESTED"] else ""))
    out.append("")

    for f in findings:
        if f["verdict"] not in ("CONFIRMED", "SUSPECTED"):
            continue
        tag = _c(use_color, f["verdict"], f["verdict"])
        out.append(f"  [{tag}] {TYPE_LABEL.get(f['type'], f['type'])}: {f['method']} {f['endpoint']}")
        out.append(f"         {_headline(f)}")
        for k, v in f["evidence"]:
            out.append(f"         {_c(use_color, 'dim', 'leaked')} {k} = {v}")
        out.append(f"         {_c(use_color, 'dim', f['url'])}")

    dead = coverage.get("dead_sessions") or []
    if n["NOT_TESTED"]:
        out.append(_c(use_color, "NOT_TESTED", "  Not tested:"))
        if dead:
            out.append(f"    - sessions that expired and could not be revived: {', '.join(dead)}")
        out.append(f"    - {n['NOT_TESTED']} check(s) skipped; capture fresh HARs (log in again) and re-run.")
    out.append("")

    out.append(_c(use_color, "head", "  Coverage"))
    out.append(f"    BOLA cross-identity reads : {coverage['bola_pairs']}")
    out.append(f"    BFLA role escalations     : {coverage['bfla_pairs']}")
    out.append(f"    parameter tamper attempts : {coverage['tamper']}"
               + ("" if coverage['writes_tested'] else "  (writes off; run with --include-writes)"))
    out.append(f"    workflow step-skips       : {coverage['step']}"
               + ("" if coverage['writes_tested'] else "  (writes off)"))
    if coverage["total_checks"] == 0:
        out.append("    Nothing could be tested. The captures share no comparable "
                   "endpoints, or every session was dead.")
    elif n["CONFIRMED"] == 0 and n["SUSPECTED"] == 0:
        out.append("    No access-control bypasses found; every testable attempt was denied.")
    out.append("")
    return "\n".join(out)


def to_json(findings, coverage):
    return json.dumps({"tool": "authzcheck", "version": __version__,
                       "coverage": coverage, "findings": findings}, indent=2)


def to_markdown(findings, coverage):
    n = counts(findings)
    L = ["# authzcheck report", "",
         f"{coverage['total_checks']} checks across {coverage['principals']} identities "
         f"({', '.join(coverage['roles'])}): "
         f"{n['CONFIRMED']} confirmed, {n['SUSPECTED']} suspected, {n['BLOCKED']} blocked, "
         f"{n['NOT_TESTED']} not tested.", ""]
    for f in findings:
        if f["verdict"] not in ("CONFIRMED", "SUSPECTED"):
            continue
        L += [f"## [{f['verdict']}] {TYPE_LABEL.get(f['type'], f['type'])}: `{f['method']} {f['endpoint']}`", "",
              _headline(f) + ".", "", f"- Request: `{f['method']} {f['url']}`"]
        L += [f"- Leaked: `{k}` = `{v}`" for k, v in f["evidence"]]
        L += [f"- Fix: {_fix(f)}", ""]
    if n["NOT_TESTED"]:
        L += ["## Not tested", "",
              f"{n['NOT_TESTED']} check(s) were skipped (expired sessions or request errors) and "
              "are **not** a clean result. Re-capture while logged in and run again.", ""]
    return "\n".join(L)


def _fix(f):
    return {
        "BOLA": "check on the server that the authenticated identity may access the requested "
                "object, on every request, not just in the UI.",
        "BFLA": "enforce the role requirement for this operation server-side; a lower role must "
                "be refused even if it knows the URL.",
        "TAMPER": "never trust a client-supplied price, quantity or status; re-derive or "
                  "re-validate it on the server.",
        "STEP": "enforce the workflow state machine on the server: a step must verify its "
                "preconditions were met before it runs.",
    }.get(f["type"], "enforce authorization on the server.")


RULES = {
    "BOLA": ("Broken Object Level Authorization", "OWASP API1:2023 / A01:2021"),
    "BFLA": ("Broken Function Level Authorization", "OWASP API5:2023 / A01:2021"),
    "TAMPER": ("Business-logic parameter tampering", "OWASP A04:2021 Insecure Design"),
    "STEP": ("Workflow step-skip / sequence flaw", "OWASP A04:2021 Insecure Design"),
}
_LEVEL = {"CONFIRMED": "error", "SUSPECTED": "warning", "NOT_TESTED": "note", "BLOCKED": "note"}


def to_sarif(findings, coverage):
    """SARIF 2.1.0: CONFIRMED -> error, SUSPECTED -> warning. Blocked/not-tested omitted."""
    rules, seen = [], {}
    for t, (name, owasp) in RULES.items():
        seen[t] = len(rules)
        rules.append({"id": f"authzcheck/{t.lower()}", "name": name,
                      "shortDescription": {"text": name},
                      "fullDescription": {"text": f"{name} ({owasp})"},
                      "helpUri": "https://github.com/thecyberfarhan/authzcheck",
                      "properties": {"owasp": owasp}})
    results = []
    for f in findings:
        if f["verdict"] not in ("CONFIRMED", "SUSPECTED"):
            continue
        results.append({
            "ruleId": f"authzcheck/{f['type'].lower()}",
            "ruleIndex": seen[f["type"]],
            "level": _LEVEL[f["verdict"]],
            "message": {"text": f"[{f['verdict']}] {_headline(f)}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["url"]},
                "region": {"startLine": 1}}}],
            "properties": {"verdict": f["verdict"], "type": f["type"],
                           "endpoint": f["endpoint"], "method": f["method"],
                           "attacker": f["attacker"], "victim": f["victim"],
                           "evidence": [f"{k}={v}" for k, v in f["evidence"]]},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {
            "name": "authzcheck", "version": __version__,
            "informationUri": "https://github.com/thecyberfarhan/authzcheck",
            "rules": rules}},
            "results": results,
            "properties": {"coverage": coverage}}],
    }, indent=2)
