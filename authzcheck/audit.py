"""The audit itself: the four checks, run statefully across every identity.

Given the model (the identities, their roles, what they own) this runs, in order:

  BOLA   object-level -- one identity reaches another's object by id
  BFLA   function-level -- a lower role reaches a higher role's operation
  TAMPER business logic -- the server accepts a price/quantity/status it should reject
  STEP   business logic -- a workflow step runs with its precondition skipped

Every probe goes through a Session, so a dead identity is logged back in before the
probe rather than quietly failing. Every verdict is decided in evidence.py from what
came back, never from the status code alone. A coverage receipt is returned next to
the findings so the run can never read as a clean pass when most of it was untested.
"""
from urllib.parse import urlsplit, urlunsplit

from . import evidence
from .engine import Sender, Session
from .har import template, positions, id_at, with_id, body_fields, set_body_field, SAFE_METHODS

# request-body fields worth tampering with, and the value to try. Economic fields
# are tested for every identity (nobody should set their own price or quantity);
# privilege fields are tested only for identities that are NOT already privileged,
# since an admin legitimately setting role=admin is not a finding.
TAMPER_ECONOMIC = {"price": "0.01", "amount": "0.01", "total": "0.01", "cost": "0.01",
                   "subtotal": "0.01", "quantity": "-1", "qty": "-1", "count": "-1",
                   "status": "approved", "state": "approved", "discount": "100", "balance": "999999"}
TAMPER_PRIVILEGE = {"role": "admin", "is_admin": True, "admin": True, "approved": True, "verified": True}
# path words that mark a one-shot workflow action (a step with a precondition)
ACTION_WORDS = ("submit", "pay", "checkout", "confirm", "approve", "complete", "finalize",
                "redeem", "apply", "activate", "publish", "cancel", "refund", "close", "ship",
                "escalate", "promote", "transfer", "withdraw")


def retargeter(target):
    if not target:
        return lambda u: u
    t = urlsplit(target)

    def r(url):
        s = urlsplit(url)
        return urlunsplit((t.scheme or s.scheme, t.netloc or s.netloc, s.path, s.query, s.fragment))
    return r


class Audit:
    def __init__(self, model, target=None, timeout=10, insecure=False, proxy=None, delay=0.0,
                 allow_writes=False, check_unauth=False, sender=None):
        self.model = model
        self.allow_writes = allow_writes
        self.check_unauth = check_unauth
        self.retarget = retargeter(target)
        self.sender = sender or Sender(timeout, insecure, proxy, delay)
        self.sessions = {p.label: Session(p, self.sender, self.retarget) for p in model.principals}
        self.findings = []
        self.cov = {"principals": len(model.principals), "roles": sorted({p.role for p in model.principals}),
                    "bola_pairs": 0, "bfla_pairs": 0, "tamper": 0, "step": 0,
                    "not_tested": 0, "dead_sessions": []}
        self._fp = self._fingerprints()

    # ---------------------------------------------------------------- helpers
    def _fingerprints(self):
        fp = {}
        for p in self.model.principals:
            others = [b for q in self.model.principals if q is not p for b in q.bodies]
            fp[p.label] = evidence.fingerprint(p.bodies, others)
        return fp

    def _session_ok(self, label, common):
        """Ensure an identity's session before a probe; record NOT TESTED if not."""
        ok, reason = self.sessions[label].ensure()
        if ok:
            return True
        self.cov["not_tested"] += 1
        if label not in self.cov["dead_sessions"] and ok is False:
            self.cov["dead_sessions"].append(label)
        note = (f"{label}'s own session could not be checked ({reason}), so this proves nothing"
                if ok is None else
                f"{label}'s recorded session is expired and a recorded login did not revive it, "
                "so this check was skipped rather than counted as blocked")
        self.findings.append({**common, "verdict": "NOT_TESTED", "status": None, "evidence": [], "note": note})
        return False

    def _add(self, **f):
        self.findings.append(f)

    # ------------------------------------------------------------------- BOLA
    def run_bola(self):
        """Every identity tries to read every other identity's objects by id."""
        done = set()
        for atk in self.model.principals:
            for r in atk.reqs:
                if not r.is_safe() and not self.allow_writes:
                    continue
                t = template(r.url)
                for pos in positions(r.url):
                    mine = id_at(r.url, pos)
                    for vic in self.model.principals:
                        if vic is atk:
                            continue
                        for vid in sorted(vic.ids_at(t, pos)):
                            if str(vid) == str(mine) or str(vid) in atk.ids_at(t, pos):
                                continue
                            key = (atk.label, r.method, t, pos, str(vid))
                            if key in done:
                                continue
                            done.add(key)
                            self._bola_probe(atk, vic, r, t, pos, mine, vid)
        return self

    def _bola_probe(self, atk, vic, r, t, pos, mine, vid):
        url = with_id(r.url, pos, vid)
        common = {"type": "BOLA", "attacker": atk.label, "attacker_role": atk.role,
                  "victim": vic.label, "victim_role": vic.role, "method": r.method,
                  "endpoint": t, "url": self.retarget(url),
                  "detail": {"where": pos[0], "from": str(mine), "to": str(vid),
                             "cross_tenant": bool(atk.tenant and vic.tenant and atk.tenant != vic.tenant)}}
        if not self._session_ok(atk.label, common):
            return
        self.cov["bola_pairs"] += 1
        status, body, _ = self.sessions[atk.label].send(r, url)
        verdict, ev = evidence.classify_read(
            status, body, self._fp[vic.label],
            victim_obj=vic.objects.get((t, pos, vid)),
            attacker_obj=atk.objects.get((t, pos, mine)), ids=(vid, mine))
        self._add(**common, verdict=verdict, status=status, evidence=ev)
        if self.check_unauth:
            s2, b2, _ = self.sessions[atk.label].send(r, url, strip_auth=True)
            v2, e2 = evidence.classify_read(s2, b2, self._fp[vic.label],
                                            victim_obj=vic.objects.get((t, pos, vid)), ids=(vid, mine))
            anon = {**common, "attacker": "anonymous", "attacker_role": "anonymous"}
            self._add(**anon, verdict=v2, status=s2, evidence=e2)

    # ------------------------------------------------------------------- BFLA
    def run_bfla(self):
        """A lower-privileged identity tries operations a higher role used.

        With roles declared (seed), 'higher' means a greater privilege rank. Without
        roles, the fallback is any operation only one identity ever used -- the others
        try it, and only CONFIRMED/SUSPECTED results are kept, since the fallback has
        no ground truth about who should be allowed.
        """
        roles_known = len(self.model.role_order) > 0
        by_route = {}   # (method, template) -> list of (principal, req)
        for p in self.model.principals:
            for r in p.reqs:
                by_route.setdefault((r.method, template(r.url)), []).append((p, r))
        for (method, t), users in by_route.items():
            if method not in SAFE_METHODS and not self.allow_writes:
                continue
            user_labels = {p.label for p, _ in users}
            # the least-privileged identity that legitimately used this route: anyone
            # below it reaching the route is the escalation we are looking for
            if roles_known:
                owner_p, owner_r = min(users, key=lambda u: self.model.rank(u[0].role))
                floor = self.model.rank(owner_p.role)
            else:
                owner_p, owner_r = users[0]
                floor = None
                if positions(owner_r.url):
                    continue  # id-bearing route with no role info: that's BOLA's job
            for low in self.model.principals:
                if low.label in user_labels:
                    continue
                if roles_known and self.model.rank(low.role) >= floor:
                    continue  # not a lower role; not a privilege escalation
                self._bfla_probe(low, owner_p, owner_r, t, method, roles_known)
        return self

    def _bfla_probe(self, low, owner_p, owner_r, t, method, roles_known):
        common = {"type": "BFLA", "attacker": low.label, "attacker_role": low.role,
                  "victim": owner_p.label, "victim_role": owner_p.role, "method": method,
                  "endpoint": t, "url": self.retarget(owner_r.url),
                  "detail": {"privileged_operation": f"{method} {t}", "held_by": owner_p.role,
                             "roles_known": roles_known}}
        if not self._session_ok(low.label, common):
            return
        self.cov["bfla_pairs"] += 1
        status, body, _ = self.sessions[low.label].send(owner_r, owner_r.url)
        verdict, ev = evidence.classify_privileged(status, body, privileged_obj=owner_r.resp_text)
        if not roles_known and verdict == "BLOCKED":
            # fallback mode has no ground truth; a denial is expected and not worth listing
            self.cov["bfla_pairs"] -= 1
            return
        self._add(**common, verdict=verdict, status=status, evidence=ev)

    # ----------------------------------------------------------------- TAMPER
    def run_tamper(self):
        """Replay an identity's own write with a price/quantity/status it should not
        be allowed to set, and see whether the server accepts the changed value."""
        if not self.allow_writes:
            return self
        seen = set()
        for p in self.model.principals:
            privileged = self.model.is_privileged(p.role)
            for r in p.reqs:
                if r.is_safe() or not r.body:
                    continue
                for field_path, key, value in body_fields(r.body):
                    low = key.lower()
                    if low in TAMPER_ECONOMIC:
                        new = TAMPER_ECONOMIC[low]
                    elif low in TAMPER_PRIVILEGE and not privileged:
                        new = TAMPER_PRIVILEGE[low]
                    else:
                        continue
                    if str(value) == str(new):
                        continue
                    sig = (p.label, r.method, template(r.url), field_path)
                    if sig in seen:
                        continue
                    seen.add(sig)
                    self._tamper_probe(p, r, field_path, key, value, new)
        return self

    def _tamper_probe(self, p, r, field_path, key, old, new):
        common = {"type": "TAMPER", "attacker": p.label, "attacker_role": p.role,
                  "victim": None, "victim_role": None, "method": r.method,
                  "endpoint": template(r.url), "url": self.retarget(r.url),
                  "detail": {"field": field_path, "from": str(old), "to": str(new)}}
        if not self._session_ok(p.label, common):
            return
        self.cov["tamper"] += 1
        tampered = set_body_field(r.body, field_path, new)
        status, body, _ = self.sessions[p.label].send(r, r.url, body=tampered)
        verdict, ev = evidence.classify_tamper(status, body, key, new)
        self._add(**common, verdict=verdict, status=status, evidence=ev)

    # ------------------------------------------------------------------- STEP
    def run_steps(self):
        """Business-logic sequence: create a fresh object, then run a later workflow
        step with the earlier steps skipped, and check the server refused.

        A workflow is a 'create' step (a POST whose response returns a new id) followed
        by action steps on that id. For each action step we create a new object, jump
        straight to that step, and read the object back: if the step took effect though
        its precondition was skipped, that is a logic flaw.
        """
        if not self.allow_writes:
            return self
        for p in self.model.principals:
            for chain in _workflows(p):
                self._step_probe(p, chain)
        return self

    def _step_probe(self, p, chain):
        create, actions, reader = chain["create"], chain["actions"], chain["reader"]
        if not self._session_ok(p.label, {"type": "STEP", "attacker": p.label,
                                          "attacker_role": p.role, "victim": None, "victim_role": None,
                                          "method": create.method, "endpoint": template(create.url),
                                          "url": self.retarget(create.url), "detail": {}}):
            return
        sess = self.sessions[p.label]
        for i, step in enumerate(actions):
            if i == 0:
                continue  # skipping nothing is not a test
            # make a fresh object so earlier runs don't taint the state
            cs, cbody, _ = sess.send(create, create.url)
            new_id = _new_id(cbody, create)
            if cs is None or not (200 <= cs < 300) or new_id is None:
                continue
            url = _retarget_id(step.url, create.url, new_id)
            before = _read(sess, reader, new_id, create.url) if reader else None
            status, body, _ = sess.send(step, url)
            after = _read(sess, reader, new_id, create.url) if reader else None
            verdict, ev = evidence.classify_effect(status, body, before, after)
            self.cov["step"] += 1
            skipped = [template(a.url) for a in actions[:i]]
            self._add(type="STEP", attacker=p.label, attacker_role=p.role, victim=None,
                      victim_role=None, method=step.method, endpoint=template(step.url),
                      url=self.retarget(url), verdict=verdict, status=status, evidence=ev,
                      detail={"skipped_steps": skipped, "reached": template(step.url),
                              "object_id": str(new_id)})

    # --------------------------------------------------------------- assemble
    def run(self):
        self.run_bola().run_bfla().run_tamper().run_steps()
        self.findings.sort(key=lambda f: (evidence.ORDER[f["verdict"]], f["type"], f["endpoint"]))
        return self.findings, self.coverage()

    def coverage(self):
        c = dict(self.cov)
        v = {k: 0 for k in evidence.VERDICTS}
        for f in self.findings:
            v[f["verdict"]] += 1
        c["verdicts"] = v
        c["total_checks"] = c["bola_pairs"] + c["bfla_pairs"] + c["tamper"] + c["step"]
        c["writes_tested"] = self.allow_writes
        return c


# ----------------------------------------------------------- workflow detection
def _workflows(p):
    """Find create -> action chains in one identity's capture.

    A create step is a POST to a collection path (no id in the path) whose response
    carries a new id. Action steps are later writes whose path contains that id and a
    known action word. A reader is a safe GET on the same object, used to confirm an
    action took effect.
    """
    chains = []
    writes = [r for r in p.reqs if not r.is_safe()]
    for cr in writes:
        if positions(cr.url):
            continue  # a create posts to the collection, not to an id
        new_id = _new_id(cr.resp_text, cr)
        if new_id is None:
            continue
        actions, reader = [], None
        for r in p.reqs:
            if r is cr:
                continue
            if str(new_id) in r.url.split("?")[0].split("/"):
                if r.is_safe():
                    reader = reader or r
                elif any(w in r.url.lower() for w in ACTION_WORDS):
                    actions.append(r)
        if len(actions) >= 2:
            actions.sort(key=lambda r: (r.started.timestamp() if r.started else 0, r.seq))
            chains.append({"create": cr, "actions": actions, "reader": reader})
    return chains


def _new_id(resp_text, create_req):
    """The id of the object a create step just made, read from its response."""
    for key, val in evidence.leaf_pairs(resp_text):
        if key.lower() in ("id", "order_id", "orderid", "uuid", "ref", "number", "token") and val:
            return val
    return None


def _retarget_id(action_url, create_url, new_id):
    """Rewrite the recorded action url to act on the freshly created id."""
    from .har import _parts
    _, segs, _ = _parts(action_url)
    out, replaced = [], False
    for s in segs:
        from .har import id_like
        if id_like(s) and not replaced:
            out.append(str(new_id))
            replaced = True
        else:
            out.append(s)
    su = urlsplit(action_url)
    return urlunsplit((su.scheme, su.netloc, "/".join(out), su.query, su.fragment))


def _read(sess, reader, new_id, create_url):
    url = _retarget_id(reader.url, create_url, new_id)
    _, body, _ = sess.send(reader, url)
    return body
