"""Deciding what a replayed response proves, and printing the proof.

authzcheck never calls a bug on a status code or a response length. A finding is
CONFIRMED only when the response carries something it should not: the victim's own
data, the data an admin-only operation returns, or the tampered value the server
should have rejected. Everything else is SUSPECTED (got through, nothing provable),
BLOCKED (correctly denied) or NOT TESTED (the session was dead or the request
failed). This is the same discipline idorproof used for object-level reads, widened
to function-level and business-logic checks.

The verdict ladder, worst first:
  CONFIRMED   proof is in hand; the exact field is printed as evidence
  SUSPECTED   access got through (2xx) but nothing provable leaked -- a manual look
  BLOCKED     the server denied it, so the control works
  NOT TESTED  nothing was learned (dead session, request error) -- never "all clear"
"""
import json
import re

DENY_TEXT = re.compile(
    r"forbidden|not\s+allowed|unauthori[sz]ed|access\s+denied|permission|not\s+permitted|"
    r"not\s+your|invalid\s+token|must\s+be\s+logged|require[sd]?\s+(?:admin|login|auth)|"
    r"validation|cannot\s+be|is\s+required|bad\s+request|precondition|not\s+in\s+state|"
    r"already\s+(?:paid|used|redeemed|submitted|processed)", re.I)

VERDICTS = ("CONFIRMED", "SUSPECTED", "BLOCKED", "NOT_TESTED")
ORDER = {"CONFIRMED": 0, "SUSPECTED": 1, "NOT_TESTED": 2, "BLOCKED": 3}


def leaf_pairs(text):
    """(field_name, string_value) for every leaf in a JSON body. [] if it is not JSON."""
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return []
    out = []

    def walk(node, key):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, bool) or node is None:
            return
        else:
            out.append((key or "value", str(node)))
    walk(obj, None)
    return out


def _identifying(values):
    """Values distinctive enough to be real evidence: long enough, and not a bare id."""
    from .har import id_like
    return {v for v in values if len(v) >= 4 and not id_like(v)}


def fingerprint(own_bodies, other_bodies):
    """Values that identify this identity's data and NOT any other identity's.

    own_bodies / other_bodies are lists of captured response strings. A value one
    identity has and the others don't (their email, name, a record's text) is what
    we look for in a cross-identity response; shared boilerplate is excluded, and so
    are the id tokens themselves, so an echoed id never counts as a leak.
    """
    own = _identifying(v for body in own_bodies for _, v in leaf_pairs(body))
    other = _identifying(v for body in other_bodies for _, v in leaf_pairs(body))
    return own - other


def is_error_body(resp_text):
    """A 2xx whose body is really an error ('forbidden', 'validation failed')."""
    try:
        obj = json.loads(resp_text)
    except (ValueError, TypeError):
        return bool(resp_text) and len(resp_text) < 400 and bool(DENY_TEXT.search(resp_text))
    if isinstance(obj, dict) and obj and set(k.lower() for k in obj) <= {
            "error", "errors", "message", "detail", "status", "code", "success", "ok", "reason"}:
        blob = json.dumps(obj)
        if DENY_TEXT.search(blob):
            return True
        # an explicit {"success": false} / {"ok": false} is a refusal too
        for k in ("success", "ok"):
            if obj.get(k) is False:
                return True
    return False


def _distinguishing(victim_obj, attacker_obj, ids):
    """Values in the victim's own captured object that the attacker's lacks.

    Catches a numeric-only leak (a card number, an amount) that a text fingerprint
    skips, while excluding the ids themselves so a swapped id is never the evidence.
    """
    vobj = {v for _, v in leaf_pairs(victim_obj)} if victim_obj else set()
    aobj = {v for _, v in leaf_pairs(attacker_obj)} if attacker_obj else set()
    return {v for v in (vobj - aobj) if len(v) >= 3 and v not in ids}


def _evidence_pairs(resp_text, leaked, limit=4):
    seen, uniq = set(), []
    for k, v in leaf_pairs(resp_text):
        if v in leaked and (k, v) not in seen:
            seen.add((k, v))
            uniq.append((k, v))
    return uniq[:limit]


def classify_read(status, resp_text, victim_fp, victim_obj=None, attacker_obj=None, ids=()):
    """Object-level (BOLA) and function-level reads: did the victim's data come back?

    CONFIRMED with the leaked field when the response carries a value that uniquely
    identifies the victim's data (fingerprint) or a distinguishing value from the
    victim's own captured object. SUSPECTED on a 2xx with no provable leak, BLOCKED
    on a denial (status or a 2xx error body), NOT TESTED on a request error.
    """
    if status is None:
        return "NOT_TESTED", []
    if status < 200 or status >= 300:
        return "BLOCKED", []
    resp_vals = {v for _, v in leaf_pairs(resp_text)}
    leaked = set(resp_vals & set(victim_fp))
    leaked |= (resp_vals & _distinguishing(victim_obj, attacker_obj, {str(i) for i in ids}))
    if not leaked:
        return ("BLOCKED" if is_error_body(resp_text) else "SUSPECTED"), []
    return "CONFIRMED", _evidence_pairs(resp_text, leaked)


def classify_privileged(status, resp_text, privileged_obj=None):
    """Function-level (BFLA): a lower role reached a higher-role/admin-only operation.

    CONFIRMED when a 2xx comes back that is not an error body AND carries the same
    distinguishing data the privileged identity itself saw (so an empty or generic
    200 is not enough). If no privileged sample is available, a real-looking 2xx data
    body is SUSPECTED, not CONFIRMED -- the reviewer confirms by hand.
    """
    if status is None:
        return "NOT_TESTED", []
    if status < 200 or status >= 300:
        return "BLOCKED", []
    if is_error_body(resp_text):
        return "BLOCKED", []
    resp_vals = {v for _, v in leaf_pairs(resp_text)}
    if privileged_obj:
        priv = {v for _, v in leaf_pairs(privileged_obj) if len(v) >= 4}
        shared = resp_vals & priv
        if shared:
            return "CONFIRMED", _evidence_pairs(resp_text, shared)
    # a non-trivial data body with no privileged sample to match against
    if len(resp_vals) >= 2:
        return "SUSPECTED", []
    return "SUSPECTED", []


def classify_tamper(status, resp_text, field, tampered_value):
    """Parameter tampering: the server should have rejected the changed value.

    CONFIRMED when a 2xx comes back that is not an error body and the response
    reflects the tampered value (the price/quantity/status we changed is echoed as
    accepted). SUSPECTED on a 2xx that accepts it without echoing it back. BLOCKED
    when the server rejects it (status or a validation error body).
    """
    if status is None:
        return "NOT_TESTED", []
    if status < 200 or status >= 300:
        return "BLOCKED", []
    if is_error_body(resp_text):
        return "BLOCKED", []
    tv = str(tampered_value)
    for k, v in leaf_pairs(resp_text):
        if v == tv and (k == field or k.lower() == str(field).lower()):
            return "CONFIRMED", [(k, v)]
    # accepted (2xx, no rejection) but the value is not echoed back to prove it stuck
    return "SUSPECTED", []


def classify_effect(status, resp_text, before_text=None, after_text=None):
    """Business-logic sequence (step-skip, out-of-order, replay): did the step take?

    A single 2xx is not proof -- the caller may re-read the object before and after.
    CONFIRMED when the object's state actually changed as the (skipped or replayed)
    step intended, shown by before_text != after_text in a meaningful way. Without a
    before/after read, a non-error 2xx is SUSPECTED, a denial BLOCKED.
    """
    if status is None:
        return "NOT_TESTED", []
    if status < 200 or status >= 300:
        return "BLOCKED", []
    if is_error_body(resp_text):
        return "BLOCKED", []
    if before_text is not None and after_text is not None:
        before = {(k, v) for k, v in leaf_pairs(before_text)}
        after = {(k, v) for k, v in leaf_pairs(after_text)}
        changed = [(k, v) for (k, v) in sorted(after - before)
                   if not str(k).lower().endswith(("at", "time", "timestamp", "updated"))]
        if changed:
            return "CONFIRMED", changed[:4]
        return "BLOCKED", []  # the step returned 2xx but nothing actually changed state
    return "SUSPECTED", []
