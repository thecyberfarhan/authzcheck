"""Business-logic checks: parameter tampering and workflow step-skip.

These need --include-writes, so the first assertion is that nothing is written
without it. Then: a trusted price/quantity/status must be CONFIRMED (and the
accepted value shown), a rejected role change must stay BLOCKED, a privileged
identity must not be flagged for a field it may legitimately set, and a workflow
step whose precondition is skipped must be CONFIRMED only when it actually took
effect.
"""
from authzcheck.audit import Audit
from conftest import model_for, verdict_map, find
from testbed import vulnerable_app


def test_no_writes_happen_without_include_writes(server, tmp_path):
    m = model_for(server, tmp_path)
    vulnerable_app.WRITES.clear()
    findings, cov = Audit(m).run()                     # writes off (default)
    assert vulnerable_app.WRITES == [], "the safe run must send no POST/PUT/PATCH/DELETE"
    assert not any(f["type"] in ("TAMPER", "STEP") for f in findings)
    assert cov["tamper"] == 0 and cov["step"] == 0


def test_price_quantity_status_tampering_is_confirmed_and_shown(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path), allow_writes=True).run()
    tampers = find(findings, "TAMPER", endpoint_contains="/orders/", verdict="CONFIRMED")
    fields = {f["detail"]["field"] for f in tampers}
    assert {"price", "qty", "status"} <= fields, "a trusted price, quantity and status must be caught"
    for f in tampers:
        assert f["evidence"], "the accepted tampered value is the evidence"


def test_rejected_field_change_stays_blocked(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path), allow_writes=True).run()
    role = find(findings, "TAMPER", endpoint_contains="/profiles/")
    assert role and {f["verdict"] for f in role} == {"BLOCKED"}, "the server rejects a role change: not a finding"


def test_privileged_identity_not_flagged_for_a_field_it_may_set(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path), allow_writes=True).run()
    # admin creating a user with role=admin is legitimate; it must not be a TAMPER finding
    assert not any(f["type"] == "TAMPER" and f["attacker"] == "admin"
                   and f["detail"]["field"].endswith("role") for f in findings)


def test_step_skip_is_confirmed_only_when_it_takes_effect(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path), allow_writes=True).run()
    pay = find(findings, "STEP", endpoint_contains="/orders/")
    close = find(findings, "STEP", endpoint_contains="/tickets/")
    assert pay and {f["verdict"] for f in pay} == {"CONFIRMED"}, \
        "paying a draft order with /submit skipped is a confirmed flaw"
    assert close and {f["verdict"] for f in close} == {"BLOCKED"}, \
        "closing a ticket that was never escalated is correctly refused"
    for f in pay:
        assert "/api/orders/{id}/submit" in f["detail"]["skipped_steps"]


def test_step_skip_uses_a_fresh_object_each_time(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path), allow_writes=True).run()
    for f in find(findings, "STEP"):
        assert f["detail"].get("object_id"), "a step-skip must create its own object, not reuse a captured one"
