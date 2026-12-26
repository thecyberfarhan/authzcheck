"""Output formats, the coverage receipt, and exit codes."""
import json

from authzcheck import cli, report
from authzcheck.audit import Audit
from conftest import model_for, capture


def _run(server, tmp_path):
    return Audit(model_for(server, tmp_path), allow_writes=True, check_unauth=True).run()


def test_json_has_findings_and_coverage(server, tmp_path):
    findings, cov = _run(server, tmp_path)
    doc = json.loads(report.to_json(findings, cov))
    assert doc["tool"] == "authzcheck" and "version" in doc
    assert doc["coverage"]["total_checks"] == cov["total_checks"]
    assert len(doc["findings"]) == len(findings)


def test_coverage_receipt_adds_up(server, tmp_path):
    findings, cov = _run(server, tmp_path)
    assert cov["total_checks"] == cov["bola_pairs"] + cov["bfla_pairs"] + cov["tamper"] + cov["step"]
    counted = sum(cov["verdicts"].values())
    assert counted == len(findings), "every finding lands in exactly one verdict bucket"
    assert cov["writes_tested"] is True


def test_markdown_lists_confirmed_with_fix(server, tmp_path):
    findings, cov = _run(server, tmp_path)
    md = report.to_markdown(findings, cov)
    assert "# authzcheck report" in md
    assert "[CONFIRMED]" in md and "Leaked:" in md and "Fix:" in md


def test_sarif_is_valid_2_1_0(server, tmp_path):
    findings, cov = _run(server, tmp_path)
    doc = json.loads(report.to_sarif(findings, cov))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "authzcheck"
    levels = {r["level"] for r in run["results"]}
    assert levels <= {"error", "warning"}, "only confirmed/suspected become SARIF results"
    # a CONFIRMED finding maps to a SARIF error
    assert any(r["level"] == "error" for r in run["results"])
    for r in run["results"]:
        assert r["ruleId"].startswith("authzcheck/")
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_exit_code_is_1_on_confirmed_and_0_when_ignored(server, tmp_path, capsys):
    a, b = capture(server, "alice", tmp_path), capture(server, "bob", tmp_path)
    args = ["--session", f"alice:user:{a}", "--session", f"bob:user:{b}", "--no-color"]
    assert cli.main(args) == 1, "confirmed BOLA must fail the run by default"
    assert cli.main(args + ["--fail-on", "none"]) == 0


def test_cli_writes_all_three_output_files(server, tmp_path):
    a, b = capture(server, "alice", tmp_path), capture(server, "bob", tmp_path)
    j, m, s = tmp_path / "o.json", tmp_path / "o.md", tmp_path / "o.sarif"
    cli.main(["--session", f"alice:user:{a}", "--session", f"bob:user:{b}", "--no-color",
              "--json", str(j), "--md", str(m), "--sarif", str(s)])
    assert json.loads(j.read_text())["findings"]
    assert "authzcheck report" in m.read_text()
    assert json.loads(s.read_text())["version"] == "2.1.0"
