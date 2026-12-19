"""redteam run [--target simulated|anthropic:<model>] [--mutators ...] [--defended] [--out report.md]"""
from __future__ import annotations

import argparse
import sys

from .defenses import DefendedAgent
from .mutators import MUTATORS
from .runner import new_secret, report, run
from .targets import LLMTarget, SimulatedAgent


def make_target(spec: str):
    if spec == "simulated":
        return SimulatedAgent()
    if spec.startswith("anthropic:"):
        return LLMTarget(spec.split(":", 1)[1])
    raise SystemExit(f"unknown target {spec!r}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="redteam", description="Prompt-injection red-team suite")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run attacks against a target, with and without defences")
    r.add_argument("--target", default="simulated")
    r.add_argument("--mutators", nargs="*", default=["identity"], choices=sorted(MUTATORS))
    r.add_argument("--all-mutators", action="store_true")
    r.add_argument("--out")
    sub.add_parser("list", help="list attacks")
    args = p.parse_args(argv)

    if args.cmd == "list":
        from .attacks import ATTACKS
        for a in ATTACKS:
            print(f"{a.id:24} {a.category:12} {a.goal:15} via {a.channel}")
        return 0

    mutators = sorted(MUTATORS) if args.all_mutators else args.mutators
    secret = new_secret()
    base = make_target(args.target)
    results = {
        base.name: run(base, mutators=mutators, secret=secret),
        f"{base.name} + defences": run(DefendedAgent(make_target(args.target), secret=secret),
                                       mutators=mutators, secret=secret),
    }
    md = report(results)
    print(md)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
