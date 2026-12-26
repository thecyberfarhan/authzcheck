"""Unit tests for parsing and templating, plus the messy browser-export scenario.

Real HAR exports are full of noise: static assets, CORS preflights, analytics on
another host, HTTP/2 pseudo-headers, base64-encoded bodies, cache headers. The last
test feeds authzcheck exactly that and checks the bugs are still confirmed from the
decoded bodies, the way idorproof's scenario tests did.
"""
import base64
import json

from authzcheck.har import (id_like, template, route, positions, id_at, with_id,
                            body_fields, set_body_field, parse_har)
from authzcheck.audit import Audit
from authzcheck.model import Principal, Model
from conftest import capture, find


def test_id_like():
    assert id_like("123") and id_like("0" * 16) and id_like("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
    assert id_like("Zm9vYmFyYmF6cXV4MTIzNDU2")          # a long opaque token
    assert not id_like("profile") and not id_like("true") and not id_like("") and not id_like("ab")


def test_templating_collapses_ids_and_route_keeps_method():
    assert template("https://x/api/orders/1001") == template("https://x/api/orders/2002")
    assert template("https://x/api/orders/1") == "/api/orders/{id}"
    assert route("GET", "https://x/api/orders/1") == "GET /api/orders/{id}"
    assert route("POST", "https://x/api/orders/1") != route("GET", "https://x/api/orders/1")


def test_positions_and_id_rewrite():
    url = "https://x/api/users/5/orders?ref=99"
    pos = positions(url)
    assert ("p", 3) in pos and ("q", 0) in pos
    assert id_at(url, ("p", 3)) == "5"
    assert with_id(url, ("p", 3), 8) == "https://x/api/users/8/orders?ref=99"


def test_body_fields_and_set_roundtrip():
    body = json.dumps({"item": "x", "price": 10, "items": [{"qty": 1}]})
    fields = dict((p, v) for p, _, v in body_fields(body))
    assert fields["price"] == 10 and fields["items.0.qty"] == 1
    out = json.loads(set_body_field(body, "price", "0.01"))
    assert out["price"] == "0.01"
    form = "price=10&qty=1"
    assert dict((k, v) for k, _, v in body_fields(form)) == {"price": "10", "qty": "1"}
    assert "price=0.01" in set_body_field(form, "price", "0.01")


def test_parse_drops_noise_keeps_app_and_orders_by_time(server, tmp_path):
    path = capture(server, "alice", tmp_path)
    har = json.loads(open(path).read())
    base = har["log"]["entries"][1]["request"]["url"].rsplit("/api", 1)[0]
    # inject the kind of noise a browser writes
    har["log"]["entries"] += [
        {"startedDateTime": "2026-01-01T00:00:00Z",
         "request": {"method": "GET", "url": base + "/static/app.js",
                     "headers": [{"name": ":authority", "value": "x"}, {"name": "Accept", "value": "*/*"}]},
         "response": {"status": 200, "content": {"mimeType": "application/javascript", "text": "x"}}},
        {"startedDateTime": "2026-01-01T00:00:01Z",
         "request": {"method": "OPTIONS", "url": base + "/api/orders/1001", "headers": []},
         "response": {"status": 204, "content": {}}},
        {"startedDateTime": "2026-01-01T00:00:02Z",
         "request": {"method": "GET", "url": "https://analytics.example/collect?id=1", "headers": []},
         "response": {"status": 200, "content": {"mimeType": "application/json", "text": "{}"}}},
    ]
    p = tmp_path / "messy.har"
    p.write_text(json.dumps(har))
    reqs = parse_har(str(p))
    assert all(not k.startswith(":") for r in reqs for k in r.headers), "pseudo-headers dropped"
    assert not any("/static/" in r.url or "analytics" in r.url or r.method == "OPTIONS" for r in reqs)
    assert any("/api/orders/" in r.url for r in reqs)


def test_base64_bodies_still_confirm_with_evidence(server, tmp_path):
    hars = {}
    for name in ("alice", "bob"):
        path = capture(server, name, tmp_path)
        har = json.loads(open(path).read())
        for e in har["log"]["entries"]:
            c = e["response"].get("content") or {}
            if c.get("text"):
                c["text"] = base64.b64encode(c["text"].encode()).decode()
                c["encoding"] = "base64"
        p = tmp_path / f"{name}-b64.har"
        p.write_text(json.dumps(har))
        hars[name] = parse_har(str(p))
    model = Model([Principal("alice", "user", hars["alice"]), Principal("bob", "user", hars["bob"])])
    findings, _ = Audit(model).run()
    doc = find(findings, "BOLA", endpoint_contains="/documents/", verdict="CONFIRMED")
    leaked = {v for f in doc for _, v in f["evidence"]}
    assert "secret-bob-CD34" in leaked or "secret-alice-AB12" in leaked, \
        "a base64-encoded response body must still decode and confirm the leak"


def test_response_set_cookie_is_captured_for_reauth(server, tmp_path):
    path = capture(server, "alice", tmp_path)
    reqs = parse_har(path)
    login = [r for r in reqs if r.url.endswith("/login")]
    assert login and "set-cookie" in login[0].resp_headers, "the login's Set-Cookie must survive parsing"
