"""Sending replays, and keeping each identity logged in while we do.

Two jobs live here. The Sender is the thin HTTP layer: one place for the proxy, the
TLS choice and the delay, so every replay shares them. The Session is the stateful
part that sets authzcheck apart from a one-shot scanner -- it holds one identity's
live credentials, checks the session is still good before every probe, and when it
has died it replays that identity's recorded login to get a fresh session before
going on. idorproof learned the hard way that a dead session reads as a clean
'blocked' and hides every bug behind it; here a session that can't be revived makes
the check NOT TESTED, never a pass.
"""
import http.client
import ssl
import time
import urllib.error
import urllib.request

from .har import SKIP_HEADERS, AUTH_HEADER_RE, SAFE_METHODS


class Sender:
    """Replays one request at a time. Holds the options every request shares."""

    def __init__(self, timeout=10, insecure=False, proxy=None, delay=0.0):
        self.timeout, self.delay, self.sent = timeout, delay, 0
        handlers = [urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
        if insecure:
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        self.opener = urllib.request.build_opener(*handlers)

    def send(self, method, url, headers, body=None):
        """Return (status, text, resp_headers). status is None on a transport error."""
        data = body.encode() if body and method not in SAFE_METHODS else None
        r = urllib.request.Request(url, data=data, headers=headers, method=method)
        if self.delay and self.sent:
            time.sleep(self.delay)
        self.sent += 1
        try:
            with self.opener.open(r, timeout=self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace"), _header_list(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), _header_list(e.headers)
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
            return None, f"__error__ {e}", []


def _header_list(msg):
    try:
        return [(k.lower(), v) for k, v in msg.items()]
    except AttributeError:
        return []


def replay_headers(req, session_auth, strip_auth=False):
    """Headers for a replay: the captured ones minus what we never resend and minus
    the captured credentials, plus the session's current (possibly refreshed) ones.
    With strip_auth, no credentials at all (the anonymous probe)."""
    out = {k: v for k, v in req.headers.items()
           if k.lower() not in SKIP_HEADERS and not AUTH_HEADER_RE.match(k)}
    if not strip_auth:
        out.update(session_auth)
    return out


def _cookie_pairs(header_value):
    for part in header_value.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name and name.lower() not in (
                "path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority"):
            yield name, value
            return  # only the leading name=value of a Set-Cookie is the cookie itself


class Session:
    """One identity's live session: current credentials, liveness, and re-login."""

    def __init__(self, principal, sender, retarget=lambda u: u):
        self.p = principal
        self.sender = sender
        self.retarget = retarget
        self.auth = self._initial_auth()
        self._alive = None            # cache within a run; reset by reauth
        self.reauthed = False

    def _initial_auth(self):
        """The credentials the capture used: the auth headers, plus a cookie jar."""
        auth, jar = {}, {}
        for r in self.p.reqs:
            for k, v in r.headers.items():
                if AUTH_HEADER_RE.match(k):
                    if k.lower() == "cookie":
                        for name, val in _all_cookie_pairs(v):
                            jar[name] = val
                    else:
                        auth.setdefault(k, v)
        if jar:
            auth["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        self._jar = jar
        return auth

    def alive(self):
        """Replay the identity's own baseline request: is the session still good?"""
        if self._alive is not None:
            return self._alive
        if not self.p.baseline:
            self._alive = None        # nothing safe to prove liveness with
            return self._alive
        b = self.p.baseline
        status, _, _ = self.sender.send(b.method, self.retarget(b.url),
                                        replay_headers(b, self.auth))
        self._alive = status is not None and 200 <= status < 300
        return self._alive

    def reauth(self):
        """Replay the recorded login to get a fresh session. True if it worked."""
        if not self.p.login_reqs:
            return False
        ok = False
        for r in self.p.login_reqs:
            status, _, resp_headers = self.sender.send(
                r.method, self.retarget(r.url), replay_headers(r, self.auth), r.body)
            for name, value in resp_headers:
                if name == "set-cookie":
                    for ck, cv in _cookie_pairs(value):
                        self._jar[ck] = cv
            ok = status is not None and 200 <= status < 300
        if self._jar:
            self.auth["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._jar.items())
        self._alive = None
        self.reauthed = True
        return self.alive() is True

    def ensure(self):
        """Make sure the session is usable before a probe.

        Returns (ok, reason). ok True means a probe through this session is
        trustworthy. If the baseline is dead we try one re-login; if that fails the
        caller must record NOT TESTED, not a pass.
        """
        if self.alive():
            return True, "live"
        if self.alive() is None:
            return None, "no baseline request to check the session with"
        if self.reauth():
            return True, "re-authenticated"
        return False, "session expired and could not be re-authenticated"

    def send(self, req, url, strip_auth=False, body=None):
        """Replay `req` at `url` with this session's current credentials."""
        return self.sender.send(req.method, self.retarget(url),
                                replay_headers(req, self.auth, strip_auth),
                                req.body if body is None else body)


def _all_cookie_pairs(cookie_header):
    for part in cookie_header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name:
            yield name, value
