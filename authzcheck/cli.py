"""Command-line interface for authzcheck."""
import argparse
import sys

from . import __version__, report
from .audit import Audit
from .model import from_seed, from_sessions

EXIT_OK, EXIT_FINDINGS, EXIT_UNTESTED = 0, 1, 2


def _parse_session(spec):
    """'label:role:path' -> (label, role, path). 'label:path' -> role defaults to label."""
    parts = spec.split(":")
    if len(parts) >= 3:
        return parts[0], parts[1], ":".join(parts[2:])
    if len(parts) == 2:
        return parts[0], parts[0], parts[1]
    raise argparse.ArgumentTypeError(
        f"--session must be label:role:file.har (or label:file.har), got {spec!r}")


def build_parser():
    p = argparse.ArgumentParser(
        prog="authzcheck",
        description="Prove broken access control (BOLA/BFLA) and business-logic flaws by "
                    "replaying several identities' captured traffic against each other, statefully.")
    src = p.add_argument_group("input (give --seed, or two or more --session)")
    src.add_argument("--seed", metavar="FILE",
                     help="JSON seed naming each identity's role, HAR and ownership (states the policy)")
    src.add_argument("--session", metavar="LABEL:ROLE:HAR", action="append", default=[],
                     type=_parse_session, help="an identity's capture; repeat for each identity")

    scope = p.add_argument_group("scope and transport")
    scope.add_argument("--scope", metavar="HOST", help="only use requests to this host (default: the most common host)")
    scope.add_argument("--target", metavar="URL", help="override scheme+host of replayed requests (e.g. http://localhost:8099)")
    scope.add_argument("--proxy", metavar="URL", help="send replays through a proxy such as Burp (http://127.0.0.1:8080)")
    scope.add_argument("--delay", type=float, default=0.0, help="seconds between requests (default: 0)")
    scope.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default: 10)")
    scope.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")

    checks = p.add_argument_group("what to test")
    checks.add_argument("--unauth", action="store_true", help="also replay every object read with no credentials")
    checks.add_argument("--include-writes", action="store_true",
                        help="also replay POST/PUT/PATCH/DELETE: enables BFLA on write operations, "
                             "parameter tampering and workflow step-skip. Changes data; disposable environments only")

    out = p.add_argument_group("output")
    out.add_argument("--json", metavar="FILE", help="write findings + coverage as JSON")
    out.add_argument("--md", metavar="FILE", help="write a Markdown report (for a pentest appendix)")
    out.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0 (for CI code scanning)")
    out.add_argument("--fail-on", choices=["confirmed", "suspected", "none"], default="confirmed",
                     help="exit 1 at this level or worse (default: confirmed). Exit 2 means nothing could be tested")
    out.add_argument("--no-color", action="store_true", help="disable coloured output")
    out.add_argument("--version", action="version", version=f"authzcheck {__version__}")
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)

    if not args.seed and not args.session:
        p.error("give --seed FILE, or at least two --session LABEL:ROLE:HAR")
    if args.seed and args.session:
        p.error("use either --seed or --session, not both")

    try:
        model = (from_seed(args.seed, args.scope) if args.seed
                 else from_sessions(args.session, args.scope))
    except (OSError, ValueError, KeyError) as e:
        p.error(f"could not build the model: {e}")

    if len(model.principals) < 2:
        p.error("need at least two identities to test access control between them")
    if any(not pr.reqs for pr in model.principals):
        empty = [pr.label for pr in model.principals if not pr.reqs]
        p.error(f"these captures have no usable requests after filtering: {', '.join(empty)} (check --scope)")

    audit = Audit(model, target=args.target, timeout=args.timeout, insecure=args.insecure,
                  proxy=args.proxy, delay=args.delay, allow_writes=args.include_writes,
                  check_unauth=args.unauth)
    findings, coverage = audit.run()

    use_color = sys.stdout.isatty() and not args.no_color
    print(report.report(findings, coverage, use_color))

    _write(args.json, report.to_json(findings, coverage))
    _write(args.md, report.to_markdown(findings, coverage))
    _write(args.sarif, report.to_sarif(findings, coverage))
    for label, path in (("JSON", args.json), ("Markdown", args.md), ("SARIF", args.sarif)):
        if path:
            print(f"  {label} written to {path}")

    n = report.counts(findings)
    if coverage["total_checks"] == 0:
        return EXIT_UNTESTED
    if args.fail_on == "confirmed" and n["CONFIRMED"]:
        return EXIT_FINDINGS
    if args.fail_on == "suspected" and (n["CONFIRMED"] or n["SUSPECTED"]):
        return EXIT_FINDINGS
    return EXIT_OK


def _write(path, text):
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


if __name__ == "__main__":
    sys.exit(main())
