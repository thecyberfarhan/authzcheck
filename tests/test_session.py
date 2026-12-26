"""The stateful part: keeping identities logged in, and never passing silently.

idorproof's hard-won lesson was that a dead session looks like a clean 'blocked' and
hides every bug behind it. authzcheck carries that over and goes further: when a
session has died it replays the recorded login to get a fresh one before the probe.
These tests kill the sessions mid-run and check both outcomes -- revived, and not
revivable -> NOT TESTED, never a pass.
"""
import json

from authzcheck import cli
from authzcheck.audit import Audit
from conftest import model_for, find, capture
from testbed import vulnerable_app


def _break_login(har_path):
    """Rewrite the recorded login so a re-auth attempt will fail (wrong password)."""
    har = json.loads(open(har_path).read())
    for e in har["log"]["entries"]:
        if e["request"]["url"].endswith("/login"):
            e["request"]["postData"]["text"] = json.dumps({"username": "x", "password": "wrong"})
    open(har_path, "w").write(json.dumps(har))


def test_expired_session_is_revived_by_the_recorded_login(server, tmp_path):
    m = model_for(server, tmp_path)                       # captures carry a valid login
    vulnerable_app.SESSIONS.clear()                       # every captured cookie is now dead
    findings, _ = Audit(m, allow_writes=True).run()
    # the bugs are still found, because each identity was logged back in first
    assert find(findings, "BOLA", verdict="CONFIRMED"), "a revived session must still find the BOLA bugs"
    assert not find(findings, verdict="NOT_TESTED"), "nothing should be left untested once logins succeed"


def test_dead_session_that_cannot_be_revived_is_not_tested_not_blocked(server, tmp_path):
    a = capture(server, "alice", tmp_path)
    b = capture(server, "bob", tmp_path)
    _break_login(a)
    _break_login(b)
    vulnerable_app.SESSIONS.clear()
    rc = cli.main(["--session", f"alice:user:{a}", "--session", f"bob:user:{b}", "--no-color"])
    assert rc == 2, "when nothing can be tested the exit code is 2, so CI does not read it as a pass"


def test_baseline_proves_the_session_before_any_probe(server, tmp_path):
    """The very first thing done for an identity is to replay its own request."""
    m = model_for(server, tmp_path, names=("alice", "bob"))
    audit = Audit(m)
    before = audit.sender.sent
    audit.sessions["alice"].ensure()
    assert audit.sender.sent > before, "ensure() must actually send the baseline request"
