"""Object-level (BOLA) checks against the vulnerable app.

The broken endpoints must be CONFIRMED with the victim's own data as evidence, and
the correctly-scoped one must stay BLOCKED. That second assertion is the point: it
tests the false-positive rate, not just that the tool finds something.
"""
from authzcheck.audit import Audit
from conftest import model_for, verdict_map, find


def test_broken_object_reads_are_confirmed_with_evidence(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path)).run()
    v = verdict_map(findings, "BOLA")
    assert v["/api/orders/{id}"] == {"CONFIRMED"}
    assert v["/api/documents/{id}"] == {"CONFIRMED"}
    assert "CONFIRMED" in v["/api/profiles/{id}"]
    # every CONFIRMED read prints at least one leaked field as proof
    for f in find(findings, "BOLA", verdict="CONFIRMED"):
        assert f["evidence"], f"a confirmed finding must carry evidence: {f}"


def test_leaked_value_is_the_victims_actual_data(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path)).run()
    doc = find(findings, "BOLA", endpoint_contains="/documents/", attacker="alice", verdict="CONFIRMED")
    leaked = {v for f in doc for _, v in f["evidence"]}
    assert "secret-bob-CD34" in leaked or "secret-carol-EF56" in leaked


def test_correctly_scoped_endpoint_is_never_flagged(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path)).run()
    v = verdict_map(findings, "BOLA")
    assert v["/api/users/{id}/settings"] == {"BLOCKED"}, "ownership is enforced here; must not be flagged"


def test_cross_tenant_reads_are_marked(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path)).run()
    xt = [f for f in find(findings, "BOLA", endpoint_contains="/documents/", verdict="CONFIRMED")
          if f["detail"].get("cross_tenant")]
    assert xt, "alice(orgA) reading carol(orgB)'s document must be flagged cross-tenant"


def test_unauth_probe_is_blocked_on_login_gated_objects(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path), check_unauth=True).run()
    anon = [f for f in find(findings, "BOLA", attacker="anonymous") if "/documents/" in f["endpoint"]]
    assert anon and {f["verdict"] for f in anon} == {"BLOCKED"}, "these need a login, so anon must be refused"


def test_an_identity_never_attacks_its_own_object(server, tmp_path):
    findings, _ = Audit(model_for(server, tmp_path)).run()
    for f in find(findings, "BOLA"):
        if f["attacker"] != "anonymous":
            assert f["detail"]["from"] != f["detail"]["to"]
