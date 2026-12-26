"""The identities under test and the authorization model that governs them.

The AnonVul benchmark (arXiv:2610.17542) found that the thing AI agents fail at
most is *policy inference*: working out, unaided, which principal may do which
operation on which object in which state. authzcheck does not try to guess that. It
takes one capture per identity and infers what it safely can from the traffic -- who
owns which object ids, which endpoints each role actually used -- and lets you state
the rest in a small seed file: the role each identity has, which roles are
privileged, and any ownership the capture didn't show. The human supplies the
policy; the tool tests it exhaustively and statefully. That division is the whole
point, and it is why a deterministic tool can beat a 23%-scoring agent here.
"""
import json

from .har import parse_har, template, positions, id_at, SAFE_METHODS, AUTH_HEADER_RE


def owned_ids(reqs):
    """{template: {pos: set(id values this identity used there)}}."""
    table = {}
    for r in reqs:
        t = template(r.url)
        for pos in positions(r.url):
            table.setdefault(t, {}).setdefault(pos, set()).add(id_at(r.url, pos))
    return table


def object_index(reqs):
    """{(template, pos, id): response_text}: what this identity saw for each object
    it legitimately accessed, used to confirm a cross-identity leak by matching."""
    idx = {}
    for r in reqs:
        if r.status and 200 <= r.status < 300:
            t = template(r.url)
            for pos in positions(r.url):
                idx[(t, pos, id_at(r.url, pos))] = r.resp_text
    return idx


def _looks_like_login(r):
    """A request that establishes a session: it sets a session cookie, returns a
    token, or posts to an auth path. Used to log an identity back in mid-run."""
    if r.method in SAFE_METHODS:
        return False
    sc = r.resp_headers.get("set-cookie", "")
    if sc and any(w in sc.lower() for w in ("session", "sess", "token", "auth", "sid")):
        return True
    path = r.url.lower()
    if any(w in path for w in ("/login", "/signin", "/sign-in", "/session", "/token", "/auth", "/authenticate")):
        return True
    body = (r.resp_text or "").lower()
    return bool(r.status and 200 <= r.status < 300 and ('"token"' in body or '"access_token"' in body or '"jwt"' in body))


class Principal:
    """One identity: a label, a role, its capture, and what it owns."""

    def __init__(self, label, role, reqs, tenant=None):
        self.label = label
        self.role = role
        self.tenant = tenant
        self.reqs = reqs
        self.owned = owned_ids(reqs)
        self.objects = object_index(reqs)
        self.bodies = [r.resp_text for r in reqs if r.status and 200 <= r.status < 300]
        self.login_reqs = [r for r in reqs if _looks_like_login(r)]
        self.baseline = self._pick_baseline()
        # the session headers this identity authenticates with, learned from its own traffic
        self.auth_header_names = sorted({k for r in reqs for k in r.headers if AUTH_HEADER_RE.match(k)})

    def _pick_baseline(self):
        """A safe request that returned the identity's own data: replayed before each
        probe to prove the session still works (idorproof's dead-session guard)."""
        for r in self.reqs:
            if r.method in SAFE_METHODS and r.status and 200 <= r.status < 300 and r.resp_text:
                return r
        for r in self.reqs:
            if r.method in SAFE_METHODS and r.status and 200 <= r.status < 300:
                return r
        return None

    def ids_at(self, t, pos):
        return self.owned.get(t, {}).get(pos, set())

    def routes(self):
        """The set of operations (method + template) this identity actually used."""
        return {(r.method, template(r.url)) for r in self.reqs}


class Model:
    """Every identity under test, plus role privilege and scope."""

    def __init__(self, principals, role_order=None, admin_roles=None, scope=None):
        self.principals = principals                      # list[Principal]
        self.role_order = role_order or []                # low -> high privilege
        self.admin_roles = set(admin_roles or [])
        self.scope = scope

    def rank(self, role):
        """Privilege rank; higher means more privileged. -1 when unknown."""
        return self.role_order.index(role) if role in self.role_order else -1

    def is_privileged(self, role):
        if role in self.admin_roles:
            return True
        return self.rank(role) == len(self.role_order) - 1 and self.rank(role) > 0

    def by_label(self, label):
        for p in self.principals:
            if p.label == label:
                return p
        return None


def _principal_from_spec(label, role, har_path, scope, tenant=None):
    reqs = parse_har(har_path, scope)
    return Principal(label, role or label, reqs, tenant)


def from_sessions(specs, scope=None):
    """Build a Model from --session label:role:file.har specs (no seed file).

    Role privilege is unknown here, so function-level checks fall back to comparing
    which operations each identity used (an endpoint only one identity ever reached
    is a candidate for the others to try).
    """
    principals = [_principal_from_spec(lbl, role, path, scope) for lbl, role, path in specs]
    return Model(principals, role_order=[], admin_roles=set(), scope=scope)


def from_seed(seed_path, scope=None):
    """Build a Model from a JSON seed that states the policy explicitly.

    {
      "scope": "api.example.com",
      "roles": { "order": ["anonymous","user","manager","admin"], "admin": ["admin"] },
      "principals": {
        "alice": { "role": "user", "har": "alice.har", "tenant": "orgA",
                   "owns": { "/api/orders/{id}": [101, 102] } },
        "admin": { "role": "admin", "har": "admin.har" }
      }
    }
    `owns` is optional: ownership is inferred from each capture and this only adds
    ids the capture didn't show. Paths in `owns` are endpoint templates.
    """
    with open(seed_path, encoding="utf-8") as f:
        seed = json.load(f)
    scope = scope or seed.get("scope")
    roles = seed.get("roles", {})
    role_order = roles.get("order", [])
    admin_roles = roles.get("admin", [])
    base = _seed_dir(seed_path)
    principals = []
    for label, spec in seed.get("principals", {}).items():
        har_path = spec["har"]
        if not _is_abs(har_path):
            har_path = base + "/" + har_path
        p = _principal_from_spec(label, spec.get("role", label), har_path, scope, spec.get("tenant"))
        for t, ids in (spec.get("owns") or {}).items():
            # add seed-stated ownership at whatever id positions the template has,
            # falling back to the last {id} when the capture showed none
            for pos in (list(p.owned.get(t, {}).keys()) or _guess_pos(t)):
                p.owned.setdefault(t, {}).setdefault(pos, set()).update(str(i) for i in ids)
        principals.append(p)
    return Model(principals, role_order=role_order, admin_roles=admin_roles, scope=scope)


def _guess_pos(t):
    """Fallback id position for a seed `owns` template whose capture showed no id
    there: the last {id} placeholder in the path."""
    segs = t.split("?")[0].split("/")
    idx = [i for i, s in enumerate(segs) if s == "{id}"]
    return [("p", idx[-1])] if idx else []


def _seed_dir(path):
    import os
    return os.path.dirname(os.path.abspath(path)) or "."


def _is_abs(p):
    return p.startswith("/") or (len(p) > 1 and p[1] == ":")
