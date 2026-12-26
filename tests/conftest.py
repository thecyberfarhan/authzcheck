"""Shared fixtures: a live copy of the vulnerable app, and helpers to capture each
identity's traffic against it and build a model the way the CLI would."""
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from authzcheck.model import Principal, Model, from_seed, from_sessions
from authzcheck.har import parse_har
from testbed import vulnerable_app, record

ROLES = {"alice": "user", "bob": "user", "carol": "user", "mgr": "manager", "admin": "admin"}
ROLE_ORDER = ["anonymous", "user", "manager", "admin"]
TENANTS = {"alice": "orgA", "bob": "orgA", "carol": "orgB", "mgr": "orgA", "admin": "orgA"}


@pytest.fixture
def server():
    vulnerable_app.reset()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), vulnerable_app.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def capture(base, name, tmp_path, use_login=True, password_wrong=False):
    har = record.record(base, name, use_login=use_login, password_wrong=password_wrong)
    path = tmp_path / f"{name}.har"
    path.write_text(json.dumps(har))
    return str(path)


def model_for(base, tmp_path, names=("alice", "bob", "carol", "mgr", "admin"),
              roles=True, tenants=True, use_login=True):
    """Build a Model from freshly captured HARs, with roles/tenants like a seed would."""
    principals = []
    for n in names:
        p = Principal(n, ROLES[n] if roles else n, parse_har(capture(base, n, tmp_path, use_login)),
                      TENANTS[n] if tenants else None)
        principals.append(p)
    return Model(principals,
                 role_order=ROLE_ORDER if roles else [],
                 admin_roles=["admin"] if roles else [],
                 scope=None)


def verdict_map(findings, ftype):
    """{endpoint: set(verdicts)} for one finding type."""
    out = {}
    for f in findings:
        if f["type"] == ftype:
            out.setdefault(f["endpoint"], set()).add(f["verdict"])
    return out


def find(findings, ftype=None, endpoint_contains=None, attacker=None, verdict=None):
    out = []
    for f in findings:
        if ftype and f["type"] != ftype:
            continue
        if endpoint_contains and endpoint_contains not in f["endpoint"]:
            continue
        if attacker and f["attacker"] != attacker:
            continue
        if verdict and f["verdict"] != verdict:
            continue
        out.append(f)
    return out
