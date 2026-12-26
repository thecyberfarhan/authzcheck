"""Function-level (BFLA) checks: a lower role reaching a higher role's operation.

The broken admin/manager reads must be CONFIRMED when a plain user reaches them; the
correctly-gated admin operations must stay BLOCKED. Without declared roles the tool
falls back to "an operation only one identity used", and must still not call the
gated operations a finding.
"""
from authzcheck.audit import Audit
from conftest import model_for, verdict_map, find


def test_lower_role_reaching_admin_listing_is_confirmed(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path), allow_writes=True).run()
    v = verdict_map(findings, "BFLA")
    # GET /api/admin/users is the broken read; POST on the same path is the gated write
    get_users = [f for f in find(findings, "BFLA", endpoint_contains="/admin/users") if f["method"] == "GET"]
    assert get_users and {f["verdict"] for f in get_users} == {"CONFIRMED"}, "any user can read the admin listing: broken"
    assert v["/api/manager/reports"] == {"CONFIRMED"}, "a user can read the manager report: broken"
    assert any(f["attacker_role"] == "user" for f in get_users)
    assert any(f["evidence"] for f in get_users), "the privileged data that leaked is the evidence"


def test_correctly_gated_operations_stay_blocked(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path), allow_writes=True).run()
    v = verdict_map(findings, "BFLA")
    assert v["/api/admin/audit"] == {"BLOCKED"}, "admin audit is gated server-side"
    # POST /api/admin/users is gated: the write attempt by non-admins must be BLOCKED
    posts = [f for f in find(findings, "BFLA") if f["method"] == "POST" and "/admin/users" in f["endpoint"]]
    assert posts and {f["verdict"] for f in posts} == {"BLOCKED"}


def test_manager_can_reach_admin_but_a_user_reaching_manager_is_the_escalation(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path)).run()
    # a user reaching the manager report is a real escalation and must be present
    mgr_report = find(findings, "BFLA", endpoint_contains="/manager/reports")
    assert any(f["attacker_role"] == "user" and f["verdict"] == "CONFIRMED" for f in mgr_report)
    # the manager is not "below" itself, so manager->manager/reports is never a finding
    assert not any(f["attacker"] == "mgr" and "/manager/reports" in f["endpoint"] for f in mgr_report)


def test_fallback_without_roles_still_avoids_false_positives(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path, roles=False), allow_writes=True).run()
    v = verdict_map(findings, "BFLA")
    # the gated admin operations must not surface as findings even with no role info
    assert "CONFIRMED" not in v.get("/api/admin/audit", set())
    # the broken admin listing is still reachable and provable
    assert "/api/admin/users" in v and "CONFIRMED" in v["/api/admin/users"]
