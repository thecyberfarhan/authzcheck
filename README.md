# authzcheck

> Proves broken access control (BOLA/BFLA) and business-logic flaws by replaying several users' traffic against each other, with evidence.

Broken access control is the #1 risk on the OWASP Top 10, and it is the kind of bug automated scanners are worst at: whether a request is a vulnerability depends on *who* sent it, *what* they own, and *what workflow state* they are in. A scanner that sees one session cannot tell. authzcheck takes one capture per identity (a user in a role), works out from the traffic who owns what, then replays each identity's requests as the wrong user and the wrong role, keeping every session alive as it goes, and reports a bug only when it can show the data or effect that should not have been reachable.

## At a glance

| | |
|---|---|
| Kind | Original |
| Status | Active |
| Language | Python |
| Requires | Python 3.10+, no dependencies |
| Skill area | Web and API testing |
| Scope | Authorized testing only |
| License | MIT |

## Why

In October 2026 a benchmark called [AnonVul](https://arxiv.org/abs/2610.17542) put six of the strongest AI agents (Claude Opus 4.8 and Sonnet 4.6, GPT-5.4, GLM 5.2, Kimi K2.6, MiniMax M2.5) against 132 real business-logic vulnerabilities. The best, Opus 4.8, found 23%. Across every agent and both the black-box and grey-box tracks, only 63 of the 132 were ever found.

The paper's failure analysis says why, and it is not a lack of effort. The two largest failure classes are **policy inference** (the agent cannot work out the rule: which principal may do which operation on which object in which state) and **process control** (the agent never manages to build and hold the identity and workflow state needed to even ask the authorization question). A third, self-assessment, is agents mistaking an HTTP 200 for impact.

A deterministic tool can take all three. The human states the policy it cannot infer (who owns what, which roles are privileged). The tool keeps each identity's session alive and rebuilds workflow state exactly, which an agent loses. And it decides every case from the data that came back, never from a status code. authzcheck is the successor to [idorproof](https://github.com/thecyberfarhan/idorproof), which did this for single-object reads between two users; authzcheck adds roles, function-level checks, stateful workflows and business-logic tampering.

## What this shows

Written for someone deciding whether to interview me. Each point is backed by something in this repo:

- **Authorization is modelled, not guessed.** The tool infers object ownership from the traffic and takes the rest (roles, privilege order, extra ownership) from a small seed file, so it tests a real policy. See [`authzcheck/model.py`](authzcheck/model.py) and [`examples/seed.json`](examples/seed.json).
- **Four classes of access-control bug, with evidence for each.** Object-level (BOLA, incl. cross-tenant), function-level (BFLA), parameter tampering, and workflow step-skip. A finding is CONFIRMED only with the leaked field or changed state in hand; a bare 2xx is SUSPECTED. See [`authzcheck/evidence.py`](authzcheck/evidence.py).
- **It is stateful.** Each identity's session is checked before every probe and, when it has expired, logged back in by replaying the recorded login. A dead session is reported NOT TESTED, never a silent pass. See [`authzcheck/engine.py`](authzcheck/engine.py).
- **It is tested for its false-positive rate.** A deliberately vulnerable multi-role app ships in [`testbed/`](testbed/vulnerable_app.py) with a correct control next to every broken one; 32 tests assert the broken ones are CONFIRMED with evidence and the correct ones stay BLOCKED. See [`tests/`](tests/).
- **It drops into a pipeline.** JSON, a Markdown pentest appendix, and SARIF 2.1.0 for CI code scanning, plus a configurable exit code and a coverage receipt. See [`authzcheck/report.py`](authzcheck/report.py).

## Requirements

- Python 3.10 or newer
- No third-party packages; the standard library only
- Two or more accounts on the app you are testing (ideally across roles and tenants), and a HAR capture from each
- Tested on Linux; the code is OS-independent

## Install

### Arch Linux, Kali Linux, Parrot OS, macOS

```bash
pipx install git+https://github.com/thecyberfarhan/authzcheck
authzcheck --version
```

Or from a clone:

```bash
git clone https://github.com/thecyberfarhan/authzcheck
cd authzcheck
pip install .
authzcheck --version
```

No third-party dependencies; the Python standard library is all it needs.

## Usage

### 1. Capture each identity

Log in as each user with your browser's DevTools (or Burp) recording, browse so each user reads their own data (and, for a role test, so a privileged user uses their admin pages once), then **Save as HAR**. One file per identity. Exports from Chrome, Firefox and Burp work as-is.

### 2. Describe the identities

Write a small seed file naming each identity's role and capture. This is the policy the tool should not have to guess.

```json
{
  "roles": { "order": ["anonymous", "user", "manager", "admin"], "admin": ["admin"] },
  "principals": {
    "alice": { "role": "user",  "har": "alice.har", "tenant": "orgA" },
    "bob":   { "role": "user",  "har": "bob.har",   "tenant": "orgA" },
    "carol": { "role": "user",  "har": "carol.har", "tenant": "orgB" },
    "admin": { "role": "admin", "har": "admin.har" }
  }
}
```

### 3. Run

```bash
authzcheck --seed seed.json
```

Reads only (BOLA) by default, so nothing is changed. To also test function-level writes, parameter tampering and workflow step-skips, add `--include-writes` (it changes data: disposable environments only):

```bash
authzcheck --seed seed.json --include-writes --sarif report.sarif
```

Without a seed, give the captures directly; roles are then unknown and only object-level checks are fully meaningful:

```bash
authzcheck --session alice:user:alice.har --session bob:user:bob.har
```

Point it at a different environment with `--target http://localhost:8099`, or through Burp with `--proxy http://127.0.0.1:8080`.

### Try it against the bundled testbed

```bash
python3 testbed/vulnerable_app.py 8099 &
for n in alice bob carol mgr admin; do python3 testbed/record.py http://127.0.0.1:8099 $n examples/$n.har; done
authzcheck --seed examples/seed.json --include-writes --unauth
```

## Options

| Flag | What it does | Default |
|---|---|---|
| `--seed FILE` | JSON seed naming each identity's role, HAR and ownership | — |
| `--session LABEL:ROLE:HAR` | An identity's capture; repeat for each (use instead of `--seed`) | — |
| `--include-writes` | Also replay writes: enables BFLA on writes, tampering and step-skip. Changes data | off |
| `--unauth` | Also replay every object read with no credentials | off |
| `--scope HOST` | Only use requests to this host | most common host |
| `--target URL` | Override scheme+host of replayed requests | from capture |
| `--proxy URL` | Send replays through a proxy such as Burp | none |
| `--delay SECONDS` | Pause between requests | 0 |
| `--timeout SECONDS` | Per-request timeout | 10 |
| `--insecure` | Skip TLS certificate verification | off |
| `--json FILE` | Write findings + coverage as JSON | — |
| `--md FILE` | Write a Markdown report (pentest appendix) | — |
| `--sarif FILE` | Write SARIF 2.1.0 (CI code scanning) | — |
| `--fail-on LEVEL` | Exit 1 at `confirmed`, `suspected`, or never (`none`). Exit 2 means nothing could be tested | confirmed |
| `--no-color` | Disable coloured output | off |

## Example output

Against the bundled testbed (trimmed):

```
authzcheck - broken access control & business-logic audit
  5 identities, roles: admin, manager, user
  56 checks ran: 38 confirmed, 2 suspected, 46 blocked

  [CONFIRMED] function-level (BFLA): GET /api/admin/users
         alice (user) reached GET /api/admin/users held by admin, HTTP 200
         leaked email = bob@orga.test
         http://127.0.0.1:8099/api/admin/users
  [CONFIRMED] object-level (BOLA): GET /api/documents/{id}
         alice read carol's object (id 11 -> 33) cross-tenant, HTTP 200
         leaked body = secret-carol-EF56
         http://127.0.0.1:8099/api/documents/33
  [CONFIRMED] parameter tampering: PATCH /api/orders/{id}
         bob set price = 0.01 (was 300) and the server accepted it, HTTP 200
         leaked price = 0.01
         http://127.0.0.1:8099/api/orders/2002
  [CONFIRMED] workflow step-skip: POST /api/orders/{id}/pay
         alice reached /api/orders/{id}/pay on a fresh object skipping /api/orders/{id}/submit, HTTP 200
         leaked status = paid
         http://127.0.0.1:8099/api/orders/1004/pay

  Coverage
    BOLA cross-identity reads : 30
    BFLA role escalations     : 15
    parameter tamper attempts : 9
    workflow step-skips       : 2
    No access-control bypasses found; every testable attempt was denied.   # <- only when there are none
```

The correctly-implemented controls in the same testbed (`GET /api/users/{id}/settings`, `GET /api/admin/audit`, the rejected role change, the ticket that cannot be closed without being escalated) are all reported BLOCKED, not flagged.

## How it works

1. Parse each HAR into requests, in the order they happened. Static assets, preflights, other hosts and HTTP/2 pseudo-headers are dropped; base64 bodies are decoded; the login and the response cookies are kept.
2. Build the model: per identity, the object ids it legitimately used, a fingerprint of its own data, and its role. Ownership is inferred from the traffic; roles and anything the capture missed come from the seed.
3. **BOLA** — replay each identity's object requests with every other identity's ids, in its own live session. CONFIRMED when the victim's fingerprint or a distinguishing value from the victim's own captured object comes back.
4. **BFLA** — for an operation only a higher role used, replay it as each lower role. CONFIRMED when the privileged response's data comes back to the lower role.
5. **Tampering** — replay an identity's own write with a price, quantity or status it should not control. CONFIRMED when the server accepts and reflects the changed value.
6. **Step-skip** — create a fresh object, jump straight to a later workflow step skipping its predecessors, and read the object back. CONFIRMED when the step took effect though its precondition was skipped.
7. Before every probe the identity's own baseline request is replayed to prove the session is alive; a dead one is re-logged-in from the recorded login, or the check is NOT TESTED. Each verdict and a coverage receipt are written to the console, JSON, Markdown and SARIF.

## Comparison

| | authzcheck | idorproof | Burp Autorize | Cloudflare API Shield |
|---|---|---|---|---|
| Object-level (BOLA) | yes, evidence-based | yes, evidence-based | yes, by response diff | yes (traffic anomaly / active scan) |
| Function-level (BFLA) | yes, role-aware | no | partial | partial |
| Business-logic tampering | yes (price/qty/status) | no | no | no |
| Workflow step-skip | yes (stateful) | no | no | sequence rules, not a test |
| More than two identities / roles | yes | two users | two sessions | n/a |
| Re-login when a session dies | yes | detects, does not re-login | manual | n/a |
| Runs offline, free, scriptable | yes | yes | needs Burp Pro | closed, commercial |
| Use that instead when… | — | you only need a quick two-user IDOR check | you live in Burp and want it interactive | you want always-on detection in production, not a pre-release test |

The closest thing that exists is Cloudflare's API Shield, whose active scanner "builds API call graphs to simulate attacker and owner contexts, then testing these contexts by sending real HTTP requests" — the same idea, but closed, commercial and tied to their platform. The open-source tools in this space ([BLfinder](https://github.com/Steven5233/BLfinder), [bizlogic](https://github.com/ekomsSavior/bizlogic), [Vex](https://github.com/Mutasem-mk4/Vex)) are small and lightly maintained; authzcheck's difference is that it proves each finding and never calls a dead session a pass.

## Limitations

- It tests what you captured. An endpoint no identity visited is never probed; coverage depends on the captures, which is why the run ends with a coverage receipt.
- Session re-login works for cookie sessions whose login is in the capture. A login that needs a one-time code, a CAPTCHA or an out-of-band step cannot be replayed; the check is reported NOT TESTED.
- Step-skip needs a create step whose response returns the new object's id, and at least two later action steps, to detect the workflow. More unusual workflows are left to a manual look.
- SUSPECTED is not a bug and not an all-clear; it marks a 2xx that got through without provable impact, for a human to judge.
- Writes (`--include-writes`) change data. Use a disposable environment.

## Testing

```bash
pip install pytest && python3 -m pytest
```

32 tests. They stand up the bundled vulnerable app, capture each identity against it, and assert the result of every check: the broken endpoints must be CONFIRMED *with the leaked value as evidence*, and the correctly-implemented controls beside them must stay BLOCKED, so the false-positive rate is tested, not just that the tool runs. Other tests kill a session mid-run and require it to be re-logged-in (and, when it can't be, reported NOT TESTED with exit code 2), feed it messy Chrome/Firefox/Burp exports with pseudo-headers and base64 bodies, and check the JSON, Markdown and SARIF output and the coverage receipt. CI runs them on Python 3.10, 3.12 and 3.13.

## Responsible use

authzcheck only replays requests you supply, from accounts you control, against a target you choose. Run it only against systems you own or are explicitly authorized to test. `--include-writes` sends real writes and will change or create data, so use it only on a disposable environment. It is a tool for finding your own access-control bugs before someone else does.

## License

MIT. See [LICENSE](LICENSE).
