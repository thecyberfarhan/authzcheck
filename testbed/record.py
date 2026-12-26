#!/usr/bin/env python3
"""Record one identity's session to a HAR file, standard library only.

Normally you produce authzcheck's input in your browser's DevTools or Burp ("Save
as HAR"); here this doubles as the test fixture and the README demo. It logs the
identity in (so the capture carries a replayable login for mid-run re-auth), then
walks a list of steps, saving each request and response in HAR order.

Usage (demo): record.py <base_url> <name> <out.har>
  where <name> is alice|bob|carol|mgr|admin -- it runs that identity's scripted flow.
"""
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

# the scripted flow each identity performs; (method, path, body-or-None)
FLOWS = {
    "alice": [("GET", "/api/account", None), ("GET", "/api/orders/1001", None),
              ("GET", "/api/profiles/1", None), ("GET", "/api/documents/11", None),
              ("GET", "/api/users/1/settings", None),
              ("POST", "/api/orders", {"item": "Desk", "price": 500, "qty": 1}),
              ("_order_submit_pay", None, None),
              ("PATCH", "/api/orders/1001", {"price": 1200, "qty": 1, "status": "paid"}),
              ("PATCH", "/api/profiles/1", {"theme": "dark", "role": "user"}),
              ("POST", "/api/tickets", None), ("_ticket_escalate_close", None, None)],
    "bob": [("GET", "/api/account", None), ("GET", "/api/orders/2002", None),
            ("GET", "/api/profiles/2", None), ("GET", "/api/documents/22", None),
            ("GET", "/api/users/2/settings", None),
            ("PATCH", "/api/orders/2002", {"price": 300, "qty": 1, "status": "paid"})],
    "carol": [("GET", "/api/account", None), ("GET", "/api/orders/3003", None),
              ("GET", "/api/profiles/3", None), ("GET", "/api/documents/33", None),
              ("GET", "/api/users/3/settings", None)],
    "mgr": [("GET", "/api/account", None), ("GET", "/api/manager/reports", None)],
    "admin": [("GET", "/api/account", None), ("GET", "/api/admin/users", None),
              ("GET", "/api/admin/audit", None),
              ("POST", "/api/admin/users", {"email": "new@corp.test", "role": "user"})],
}


def _send(base, method, path, headers, body):
    url = base.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None and method not in ("GET", "HEAD") else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace"), list(r.headers.items())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), list(e.headers.items())


def _entry(method, url, req_headers, body, status, text, resp_headers):
    return {
        "startedDateTime": datetime.now(timezone.utc).isoformat(),
        "request": {"method": method, "url": url,
                    "headers": [{"name": k, "value": v} for k, v in req_headers.items()],
                    "postData": {"mimeType": "application/json", "text": json.dumps(body)} if body is not None else {}},
        "response": {"status": status, "content": {"mimeType": "application/json", "text": text},
                     "headers": [{"name": k, "value": v} for k, v in resp_headers]},
    }


def record(base, name, use_login=True, password_wrong=False):
    """Run `name`'s flow and return a HAR dict. If use_login, the capture starts with
    a POST /login (replayable for re-auth); otherwise it uses a static Bearer token."""
    base = base.rstrip("/")
    entries = []
    cookie = None
    if use_login:
        pw = {"alice": "pw-alice", "bob": "pw-bob", "carol": "pw-carol", "mgr": "pw-mgr", "admin": "pw-admin"}[name]
        if password_wrong:
            pw = "wrong"
        lbody = {"username": name, "password": pw}
        status, text, rh = _send(base, "POST", "/login", {"Content-Type": "application/json"}, lbody)
        url = base + "/login"
        entries.append(_entry("POST", url, {"Content-Type": "application/json"}, lbody, status, text, rh))
        for k, v in rh:
            if k.lower() == "set-cookie":
                cookie = v.split(";")[0]
        auth = {"Cookie": cookie} if cookie else {}
    else:
        auth = {"Authorization": f"Bearer tok-{name}"}

    def run(method, path, body):
        headers = dict(auth)
        headers["Content-Type"] = "application/json"
        status, text, rh = _send(base, method, path, headers, body)
        entries.append(_entry(method, base + path, headers, body, status, text, rh))
        return status, text

    for method, path, body in FLOWS[name]:
        if method == "_order_submit_pay":
            # create a draft was the previous step; recover its id and run submit then pay
            oid = json.loads(entries[-1]["response"]["content"]["text"]).get("id")
            run("POST", f"/api/orders/{oid}/submit", {})
            run("POST", f"/api/orders/{oid}/pay", {})
        elif method == "_ticket_escalate_close":
            tid = json.loads(entries[-1]["response"]["content"]["text"]).get("id")
            run("POST", f"/api/tickets/{tid}/escalate", {})
            run("POST", f"/api/tickets/{tid}/close", {})
        else:
            run(method, path, body)
    return {"log": {"version": "1.2", "creator": {"name": "authzcheck-record"}, "entries": entries}}


def main():
    base, name, out = sys.argv[1], sys.argv[2], sys.argv[3]
    har = record(base, name)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(har, f, indent=2)
    print(f"wrote {out} ({len(har['log']['entries'])} entries for {name})")


if __name__ == "__main__":
    main()
