"""Reading HAR captures, and the request model everything else works on.

A HAR file is what a browser's DevTools or Burp writes when you "Save as HAR":
every request a logged-in user made and the response that came back. authzcheck
takes one capture per identity (a user in a role) and works out, from the traffic
alone, which endpoints carry object ids, which identity owns which object, and in
what order a multi-step workflow happened.

This module is the parsing and templating layer. It is deliberately close to
idorproof's (the single-identity predecessor) so the two agree on what an "object
id" is and how two URLs collapse to one endpoint, but it keeps more: the response
headers and the request order, which the stateful and function-level checks need
and idorproof threw away.
"""
import base64
import collections
import json
import re
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
B64ID_RE = re.compile(r"^[A-Za-z0-9_-]{20,}={0,2}$")  # opaque tokens / base64 ids used as object keys

# Headers we never replay verbatim: recomputed by the client, connection-scoped, or
# they would turn an answer into a 304 (which is not a 2xx and would read as "blocked").
SKIP_HEADERS = {"content-length", "host", "connection", "accept-encoding", "transfer-encoding",
                "keep-alive", "if-none-match", "if-modified-since", "if-match", "if-unmodified-since",
                "upgrade", "te", "proxy-connection"}
# Headers that carry the session. Stripped when we replay with no credentials, and the
# set we refresh when a session dies and we log the identity back in.
AUTH_HEADER_RE = re.compile(
    r"^(authorization|cookie|x-api-key|api-key|apikey|x-auth-token|x-access-token|"
    r"x-csrf-token|x-xsrf-token|token|x-session-id)$", re.I)
SAFE_METHODS = {"GET", "HEAD"}
STATIC_EXT = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|txt)$", re.I)
STATIC_MIME = ("image/", "font/", "text/css", "javascript", "video/", "audio/")


def id_like(value):
    """Is this path segment or query value an object id we might tamper with?

    Numbers, UUIDs, long hex strings and long opaque tokens count. Short words
    ('profile', 'orders') and ordinary query values do not, so templating does not
    collapse two genuinely different endpoints into one.
    """
    if value is None:
        return False
    v = str(value)
    if not v or v in ("true", "false", "null"):
        return False
    return bool(v.isdigit() or UUID_RE.match(v) or HEX_RE.match(v) or B64ID_RE.match(v))


# ---------------------------------------------------------------- request model
class Req:
    """One captured request and its response, normalised for replay."""
    __slots__ = ("method", "url", "headers", "body", "status", "resp_text",
                 "resp_headers", "started", "seq")

    def __init__(self, method, url, headers, body, status, resp_text,
                 resp_headers=None, started=None, seq=0):
        self.method = method.upper()
        self.url = url
        self.headers = headers                 # dict, original-case keys
        self.body = body                       # str or None (request body)
        self.status = status                   # int or None (captured status)
        self.resp_text = resp_text             # str (captured response body)
        self.resp_headers = resp_headers or {} # dict, lower-case keys
        self.started = started                 # datetime or None (for ordering)
        self.seq = seq                         # stable fallback order within a capture

    def host(self):
        return urlsplit(self.url).netloc.lower()

    def is_safe(self):
        return self.method in SAFE_METHODS


def _body_text(content):
    text = content.get("text") or ""
    if content.get("encoding") == "base64" and text:
        try:
            return base64.b64decode(text).decode("utf-8", "replace")
        except (ValueError, TypeError):
            return ""
    return text


def _is_noise(rq, rs, url):
    """Browser exports are full of things a logic test can't use."""
    path = urlsplit(url).path
    mime = ((rs.get("content") or {}).get("mimeType") or "").lower()
    return (rq.get("method", "GET").upper() == "OPTIONS"
            or not rs.get("status")
            or STATIC_EXT.search(path) is not None
            or any(m in mime for m in STATIC_MIME))


def _parse_started(entry):
    ts = entry.get("startedDateTime")
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def parse_har(path, scope=None):
    """Read a HAR file into Req objects, in the order the requests happened.

    Static assets, CORS preflights, failed entries and other hosts are dropped
    (scope=host, or the capture's most common host when scope is None). HTTP/2
    pseudo-headers like :authority are dropped. base64 bodies are decoded. Unlike
    idorproof this keeps POST/PUT/PATCH/DELETE in the list -- a login and the steps
    of a workflow are writes -- and keeps the response headers so a dead session
    can be logged back in. What is *replayed* is still gated by method elsewhere.
    """
    with open(path, encoding="utf-8") as f:
        har = json.load(f)
    entries = har.get("log", {}).get("entries", []) if isinstance(har, dict) else []
    rows = []
    for i, entry in enumerate(entries):
        rq, rs = entry.get("request", {}), entry.get("response", {})
        url = rq.get("url")
        if not url or not url.startswith(("http://", "https://")) or _is_noise(rq, rs, url):
            continue
        rows.append((i, entry, rq, rs, url))
    if not rows:
        return []
    hosts = collections.Counter(urlsplit(u).netloc.lower() for *_, u in rows)
    keep = (scope or hosts.most_common(1)[0][0]).lower()
    keep = urlsplit(keep).netloc.lower() if "://" in keep else keep
    reqs = []
    for i, entry, rq, rs, url in rows:
        if urlsplit(url).netloc.lower() != keep:
            continue
        headers = {h["name"]: h["value"] for h in rq.get("headers", [])
                   if h.get("name") and not h["name"].startswith(":")}
        if not any(k.lower() == "cookie" for k in headers) and rq.get("cookies"):
            headers["Cookie"] = "; ".join(f"{c['name']}={c.get('value', '')}"
                                          for c in rq["cookies"] if c.get("name"))
        resp_headers = {}
        for h in rs.get("headers", []):
            if h.get("name"):
                resp_headers.setdefault(h["name"].lower(), h.get("value", ""))
        body = (rq.get("postData") or {}).get("text")
        reqs.append(Req(rq.get("method", "GET"), url, headers, body, rs.get("status"),
                        _body_text(rs.get("content") or {}), resp_headers,
                        _parse_started(entry), i))
    reqs.sort(key=_order_key)
    return reqs


def _order_key(r):
    """Timestamped requests in time order; untimed ones keep capture order, after them."""
    if r.started is None:
        return (1, 0.0, r.seq)
    return (0, r.started.timestamp(), r.seq)


# ------------------------------------------------------------------- templating
def _parts(url):
    s = urlsplit(url)
    segs = s.path.split("/")                      # keeps leading '' so indexes are stable
    query = parse_qsl(s.query, keep_blank_values=True)
    return s, segs, query


def positions(url):
    """The id-bearing positions in a URL: ('p', i) a path segment, ('q', j) a query value."""
    _, segs, query = _parts(url)
    pos = [("p", i) for i, seg in enumerate(segs) if id_like(seg)]
    pos += [("q", j) for j, (_, v) in enumerate(query) if id_like(v)]
    return pos


def template(url):
    """A stable, id-blanked key for the endpoint, so /orders/1 and /orders/2 are one."""
    _, segs, query = _parts(url)
    tsegs = ["{id}" if id_like(s) else s for s in segs]
    tq = sorted(f"{k}={{id}}" if id_like(v) else f"{k}={v}" for k, v in query)
    return "/".join(tsegs) + ("?" + "&".join(tq) if tq else "")


def route(method, url):
    """method + template: the key that identifies one operation for function-level checks."""
    return f"{method.upper()} {template(url)}"


def id_at(url, pos):
    _, segs, query = _parts(url)
    return segs[pos[1]] if pos[0] == "p" else query[pos[1]][1]


def with_id(url, pos, new_id):
    """Return url with the id at `pos` replaced by new_id."""
    s, segs, query = _parts(url)
    if pos[0] == "p":
        segs = list(segs)
        segs[pos[1]] = str(new_id)
        path, q = "/".join(segs), s.query
    else:
        query = list(query)
        k = query[pos[1]][0]
        query[pos[1]] = (k, str(new_id))
        path, q = s.path, urlencode(query)
    return urlunsplit((s.scheme, s.netloc, path, q, s.fragment))


# -------------------------------------------------------------- request bodies
def body_fields(body):
    """Flatten a request body into [(path, key, value)] leaves, for tampering.

    Handles JSON objects/arrays and application/x-www-form-urlencoded bodies. The
    path is a dotted trail ('items.0.qty') so a tampered body can be rebuilt exactly.
    Returns [] for bodies we can't parse (multipart, opaque), which are left alone.
    """
    if not body:
        return []
    body = body.strip()
    if body[:1] in ("{", "["):
        try:
            obj = json.loads(body)
        except (ValueError, TypeError):
            return []
        out = []

        def walk(node, trail):
            if isinstance(node, dict):
                for k, v in node.items():
                    walk(v, trail + [str(k)])
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    walk(v, trail + [str(i)])
            else:
                out.append((".".join(trail), trail[-1] if trail else "", node))
        walk(obj, [])
        return out
    if "=" in body and "\n" not in body:
        pairs = parse_qsl(body, keep_blank_values=True)
        return [(k, k, v) for k, v in pairs]
    return []


def set_body_field(body, field_path, new_value):
    """Return `body` with the leaf at `field_path` set to new_value, same format."""
    if not body:
        return body
    body = body.strip()
    if body[:1] in ("{", "["):
        obj = json.loads(body)
        trail = field_path.split(".")
        node = obj
        for step in trail[:-1]:
            node = node[int(step)] if isinstance(node, list) else node[step]
        last = trail[-1]
        if isinstance(node, list):
            node[int(last)] = new_value
        else:
            node[last] = new_value
        return json.dumps(obj)
    pairs = parse_qsl(body, keep_blank_values=True)
    return urlencode([(k, str(new_value) if k == field_path else v) for k, v in pairs])
