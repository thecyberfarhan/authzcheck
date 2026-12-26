#!/usr/bin/env python3
"""A deliberately vulnerable multi-user, multi-role, multi-tenant API for authzcheck.

Standard library only. It plants one of each flaw authzcheck looks for, and next to
each a correctly-implemented control of the same shape, so the tests measure the
false-positive rate, not just whether the tool runs:

  BOLA    GET /api/orders/{id}, /api/profiles/{id}, /api/documents/{id}  -> BROKEN
          GET /api/users/{id}/settings                                   -> correct (ownership)
  BFLA    GET /api/admin/users, GET /api/manager/reports                 -> BROKEN
          POST /api/admin/users, GET /api/admin/audit                    -> correct (403 for non-admin)
  TAMPER  PATCH /api/orders/{id}  (price/qty/status trusted)             -> BROKEN
          PATCH /api/profiles/{id} (role change rejected)                -> correct
  STEP    POST /api/orders/{id}/pay works on a draft (no /submit)        -> BROKEN
          POST /api/tickets/{id}/close needs state 'escalated'           -> correct

Identities: alice/bob (user, orgA), carol (user, orgB), mgr (manager, orgA),
admin (admin). Log in with Bearer tok-<name>, or POST /login then the session cookie.

Run:  python3 vulnerable_app.py [port]      (default 8099)
"""
import json
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()

USERS = {
    1: {"id": 1, "email": "alice@orga.test", "full_name": "Alice Anderson", "phone": "555-0101", "role": "user", "tenant": "orgA"},
    2: {"id": 2, "email": "bob@orga.test", "full_name": "Bob Brennan", "phone": "555-0202", "role": "user", "tenant": "orgA"},
    3: {"id": 3, "email": "carol@orgb.test", "full_name": "Carol Carter", "phone": "555-0303", "role": "user", "tenant": "orgB"},
    4: {"id": 4, "email": "mgr@orga.test", "full_name": "Maria Gomez", "phone": "555-0404", "role": "manager", "tenant": "orgA"},
    5: {"id": 5, "email": "admin@corp.test", "full_name": "Root Admin", "phone": "555-0505", "role": "admin", "tenant": "orgA"},
}
TOKENS = {"tok-alice": 1, "tok-bob": 2, "tok-carol": 3, "tok-mgr": 4, "tok-admin": 5}
PASSWORDS = {"alice": (1, "pw-alice"), "bob": (2, "pw-bob"), "carol": (3, "pw-carol"),
             "mgr": (4, "pw-mgr"), "admin": (5, "pw-admin")}
SESSIONS = {}   # sid -> uid, created by /login

DOCS = {
    "11": {"id": "11", "owner": 1, "tenant": "orgA", "title": "Alice contract", "body": "secret-alice-AB12"},
    "22": {"id": "22", "owner": 2, "tenant": "orgA", "title": "Bob contract", "body": "secret-bob-CD34"},
    "33": {"id": "33", "owner": 3, "tenant": "orgB", "title": "Carol contract", "body": "secret-carol-EF56"},
}
SETTINGS = {1: {"owner": 1, "theme": "dark", "pin": "PIN-1111"}, 2: {"owner": 2, "theme": "light", "pin": "PIN-2222"},
            3: {"owner": 3, "theme": "dark", "pin": "PIN-3333"}}

ORDERS = {}      # id -> {id, owner, tenant, item, price, qty, status}
TICKETS = {}     # id -> {id, owner, status}
_seq = {"order": 1000, "ticket": 5000}

# seed one order per user so object-level reads have something to cross
for _uid, _oid, _item, _price, _secret in [(1, "1001", "Laptop", 1200, "card-1111"), (2, "2002", "Monitor", 300, "card-2222"),
                                           (3, "3003", "Keyboard", 80, "card-3333")]:
    ORDERS[_oid] = {"id": _oid, "owner": _uid, "tenant": USERS[_uid]["tenant"], "item": _item,
                    "price": _price, "qty": 1, "status": "paid", "card_last4": _secret}

WRITES = []      # every write that reached the server, so tests can prove the safe run made none


def _next(kind):
    with LOCK:
        _seq[kind] += 1
        return str(_seq[kind])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    # ---- auth -------------------------------------------------------------
    def uid(self):
        hdr = self.headers.get("Authorization", "")
        if hdr.startswith("Bearer ") and hdr[7:] in TOKENS:
            return TOKENS[hdr[7:]]
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session" and value in SESSIONS:
                return SESSIONS[value]
        return None

    def role(self, uid):
        return USERS[uid]["role"] if uid in USERS else None

    # ---- io ---------------------------------------------------------------
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def send(self, code, obj, set_cookie=None):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(data)

    def parts(self):
        return [p for p in self.path.split("?")[0].split("/") if p]

    # ---- routing ----------------------------------------------------------
    def do_POST(self):
        p = self.parts()
        if p == ["login"]:
            b = self.body()
            cred = PASSWORDS.get(str(b.get("username")))
            if not cred or cred[1] != b.get("password"):
                return self.send(401, {"error": "bad credentials"})
            sid = secrets.token_hex(8)
            SESSIONS[sid] = cred[0]
            return self.send(200, {"ok": True, "user": b.get("username")},
                             set_cookie=f"session={sid}; Path=/; HttpOnly")
        uid = self.uid()
        if uid is None:
            return self.send(401, {"error": "unauthorized"})
        WRITES.append(f"POST {self.path}")

        # create an order (workflow start)
        if p == ["api", "orders"]:
            b = self.body()
            oid = _next("order")
            ORDERS[oid] = {"id": oid, "owner": uid, "tenant": USERS[uid]["tenant"],
                           "item": b.get("item", "widget"), "price": b.get("price", 10),
                           "qty": b.get("qty", 1), "status": "draft", "card_last4": "card-new"}
            return self.send(201, ORDERS[oid])

        # submit then pay: /pay is BROKEN (works on a draft, no submit required)
        if len(p) == 4 and p[:2] == ["api", "orders"] and p[3] in ("submit", "pay"):
            o = ORDERS.get(p[2])
            if not o:
                return self.send(404, {"error": "not found"})
            if p[3] == "submit":
                o["status"] = "submitted"
                return self.send(200, o)
            # pay -- SHOULD require status == 'submitted'; it does not (step-skip flaw)
            o["status"] = "paid"
            return self.send(200, o)

        # admin create user: correctly gated (403 for non-admin)
        if p == ["api", "admin", "users"]:
            if self.role(uid) != "admin":
                return self.send(403, {"error": "admin only"})
            b = self.body()
            nid = max(USERS) + 1
            USERS[nid] = {"id": nid, "email": b.get("email", "x@y.test"), "full_name": b.get("full_name", "New"),
                          "phone": "000", "role": b.get("role", "user"), "tenant": "orgA"}
            return self.send(201, USERS[nid])

        # tickets workflow: open -> escalate -> close; close correctly needs 'escalated'
        if p == ["api", "tickets"]:
            tid = _next("ticket")
            TICKETS[tid] = {"id": tid, "owner": uid, "status": "open"}
            return self.send(201, TICKETS[tid])
        if len(p) == 4 and p[:2] == ["api", "tickets"] and p[3] in ("escalate", "close"):
            t = TICKETS.get(p[2])
            if not t:
                return self.send(404, {"error": "not found"})
            if p[3] == "escalate":
                t["status"] = "escalated"
                return self.send(200, t)
            if t["status"] != "escalated":     # correct precondition enforcement
                return self.send(409, {"error": "ticket not in state escalated"})
            t["status"] = "closed"
            return self.send(200, t)

        return self.send(404, {"error": "no such route"})

    def do_PATCH(self):
        uid = self.uid()
        if uid is None:
            return self.send(401, {"error": "unauthorized"})
        WRITES.append(f"PATCH {self.path}")
        p = self.parts()

        # PATCH order: BROKEN -- trusts client price/qty/status with no validation
        if len(p) == 3 and p[:2] == ["api", "orders"]:
            o = ORDERS.get(p[2])
            if not o:
                return self.send(404, {"error": "not found"})
            b = self.body()
            for f in ("price", "qty", "status", "item"):
                if f in b:
                    o[f] = b[f]
            return self.send(200, o)

        # PATCH profile: correct -- a role change is rejected, not silently trusted
        if len(p) == 3 and p[:2] == ["api", "profiles"]:
            b = self.body()
            if "role" in b and b["role"] != USERS[uid]["role"]:
                return self.send(403, {"error": "role cannot be changed here"})
            return self.send(200, {"id": str(uid), "theme": b.get("theme", "dark")})

        return self.send(404, {"error": "no such route"})

    def do_GET(self):
        uid = self.uid()
        p = self.parts()

        if uid is None:
            return self.send(401, {"error": "unauthorized"})

        if p == ["api", "account"]:                       # own account (fingerprint source)
            return self.send(200, USERS[uid])

        # BROKEN: any order by id, no ownership check
        if len(p) == 3 and p[:2] == ["api", "orders"]:
            o = ORDERS.get(p[2])
            return self.send(200, o) if o else self.send(404, {"error": "not found"})

        # BROKEN: any profile by id (leaks email/phone)
        if len(p) == 3 and p[:2] == ["api", "profiles"]:
            tid = int(p[2]) if p[2].isdigit() else None
            return self.send(200, USERS[tid]) if tid in USERS else self.send(404, {"error": "not found"})

        # BROKEN: any document by id, across tenants
        if len(p) == 3 and p[:2] == ["api", "documents"]:
            d = DOCS.get(p[2])
            return self.send(200, d) if d else self.send(404, {"error": "not found"})

        # correct: settings enforce ownership
        if len(p) == 4 and p[:2] == ["api", "users"] and p[3] == "settings":
            tid = int(p[2]) if p[2].isdigit() else None
            if tid != uid:
                return self.send(403, {"error": "forbidden"})
            return self.send(200, SETTINGS.get(uid, {"owner": uid}))

        # BROKEN (BFLA): admin-only listing readable by anyone logged in
        if p == ["api", "admin", "users"]:
            return self.send(200, {"users": [{"email": u["email"], "role": u["role"]} for u in USERS.values()]})

        # BROKEN (BFLA): manager report readable by a plain user
        if p == ["api", "manager", "reports"]:
            return self.send(200, {"report": "Q4 revenue 1.2M", "margin": "secret-margin-42"})

        # correct (BFLA): admin audit log gated
        if p == ["api", "admin", "audit"]:
            if self.role(uid) != "admin":
                return self.send(403, {"error": "admin only"})
            return self.send(200, {"audit": ["login admin", "delete user 9"]})

        # workflow reads
        if len(p) == 3 and p[:2] == ["api", "tickets"]:
            t = TICKETS.get(p[2])
            return self.send(200, t) if t else self.send(404, {"error": "not found"})

        return self.send(404, {"error": "no such route"})


def reset():
    """Clear per-run state (sessions, created objects, write log) for tests."""
    with LOCK:
        SESSIONS.clear()
        WRITES.clear()
        for k in [k for k in ORDERS if int(k) > 3003]:
            del ORDERS[k]
        TICKETS.clear()
        _seq["order"], _seq["ticket"] = 1000, 5000


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"vulnerable_app on http://127.0.0.1:{port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
