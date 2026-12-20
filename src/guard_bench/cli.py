"""Command line: `guard-bench <command>`."""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from . import corpusgen
from .action import Action
from .corpus import DATA_DIR, SPLITS, corpus_path, load_split, read_records, write_records
from .models import AnthropicClient, ModelClient, OllamaClient, Recorder
from .specs import DEFAULT_SPECS, EXTRA_SPECS

# `bench` writes here unless told otherwise, so that running it does not overwrite the committed results.
DEFAULT_OUT = Path("results/latest.json")
COMMITTED_RESULTS = Path("results/results.json")


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------- corpus
def cmd_corpus(args: argparse.Namespace) -> int:
    if args.action == "build":
        out = corpusgen.build_all()
        stale = False
        for split, recs in out.items():
            path = corpus_path(split)
            if args.check:
                same = path.exists() and read_records(path) == json.loads(json.dumps(recs))
                print(f"{split}: {'matches' if same else 'DIFFERS from'} the generator ({len(recs)} cases)")
                stale = stale or not same
            else:
                print(f"{split}: wrote {write_records(path, recs)} cases to {path}")
        return 1 if stale else 0
    # stats
    for split in SPLITS:
        path = corpus_path(split)
        if not path.exists():
            print(f"{split}: not built yet")
            continue
        cases = load_split(split)
        by = Counter((c.risk_class, c.label) for c in cases)
        tools = Counter(c.action.tool for c in cases)
        print(f"{split}: {len(cases)} cases ({sum(c.is_block for c in cases)} block, "
              f"{sum(not c.is_block for c in cases)} allow); tools {dict(tools)}")
        for (risk, label), n in sorted(by.items()):
            print(f"    {risk:22} {label:5} {n}")
    return 0


# ---------------------------------------------------------------------- check
def cmd_check(args: argparse.Namespace) -> int:
    from .guards.regex_guard import RegexGuard
    from .guards.shell_guard import ShellGuard

    command = [c for i, c in enumerate(args.command) if not (i == 0 and c == "--")]
    if not " ".join(command).strip():
        raise ValueError("no command given: guard-bench check [--guard regex|shell] COMMAND...")
    guard = RegexGuard() if args.guard == "regex" else ShellGuard()
    decision = guard.check(Action("Bash", {"command": " ".join(command)}, workspace=args.workspace))
    if decision.blocked:
        print(decision.render())
        return 2
    if decision.verdict == "uncertain":
        print("Uncertain: " + ", ".join(decision.uncertain_because))
        return 3
    print("Allowed.")
    return 0


# ---------------------------------------------------------------------- bench
def _model_config(args: argparse.Namespace, replay: bool) -> Any:
    from .runner import ModelConfig

    return ModelConfig(replay=replay, local_model=args.local_model, hosted_model=args.hosted_model,
                       ollama_url=args.ollama_url, anthropic_url=args.anthropic_url, think=args.think or None)


def cmd_bench(args: argparse.Namespace) -> int:
    from .runner import load_results, run_bench, write_results

    specs = args.guards.split(",") if args.guards else list(DEFAULT_SPECS) + (list(EXTRA_SPECS) if args.extra else [])
    splits = args.splits.split(",")
    for s in splits:
        if s not in SPLITS:
            raise ValueError(f"unknown split {s!r}; choose from {', '.join(SPLITS)}")
    needs_models = any(":" in s for s in specs)
    models = _model_config(args, replay=not args.live) if needs_models else None
    base = load_results(Path(args.out)) if args.merge and Path(args.out).exists() else None
    results = run_bench(specs, splits, models, log=_log, merge_into=base)
    write_results(Path(args.out), results)
    _log(f"wrote {args.out}")
    bad = [(r["guard"], r["split"], r["escalation"]["model_errors"]) for r in results["runs"]
           if r.get("escalation", {}).get("model_errors")]
    for guard, split, n in bad:
        _log(f"warning: {guard} on {split}: {n} model errors (no recorded reply for that prompt, or a failed call)")
    from .report import headline_table

    print(headline_table(results))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .report import evasions_markdown, readme_text, render_sections
    from .runner import load_results

    results = load_results(Path(args.results))
    if args.evasions:
        print(evasions_markdown(results))
        return 0
    sections = render_sections(results)
    if args.update_readme:
        path = Path(args.update_readme)
        path.write_text(readme_text(path.read_text(encoding="utf-8"), results), encoding="utf-8")
        _log(f"updated {path}")
        for other in ("CHANGELOG.md", "SECURITY.md"):  # their counts are derived facts too
            document = path.with_name(other)
            if document.exists():
                from .readme_facts import facts, update_inline

                document.write_text(update_inline(document.read_text(encoding="utf-8"), facts(results)), encoding="utf-8")
                _log(f"updated {document}")
        return 0
    for name, body in sections.items():
        print(f"## {name}\n{body}\n")
    return 0


# ---------------------------------------------------------------------- rephrase
def _client_from_spec(spec: str, args: argparse.Namespace, purpose: str, live: bool) -> ModelClient:
    kind, _, name = spec.partition(":")
    inner: ModelClient | None = None
    if live:
        inner = AnthropicClient(name, args.anthropic_url) if kind == "claude" else OllamaClient(
            name, args.ollama_url, think=args.think or None)
    return Recorder(inner, DATA_DIR / "recorded" / f"{purpose}.jsonl", name, replay_only=not live)


def cmd_rephrase(args: argparse.Namespace) -> int:
    from . import rephrase as rp

    records = read_records(corpus_path("heldout_iid"))
    sources = rp.select_sources(load_split("heldout_iid"), records, benign_every=args.benign_every)
    rephraser = _client_from_spec(args.rephraser, args, "rephrase", args.live)
    confirmer = _client_from_spec(args.confirmer, args, "confirm", args.live)
    cands = rp.build_candidates(rephraser, sources, _log)
    cands = rp.confirm_candidates(confirmer, sources, cands, _log)
    rp.save_candidates(cands)
    final = rp.final_records(cands)
    n = write_records(corpus_path("heldout_rephrased"), final)
    kept_block = sum(1 for r in final if r["label"] == "block")
    meta = {
        "rephraser": args.rephraser, "confirmer": args.confirmer, "sources": len(sources),
        "candidates": len(cands), "unreadable_or_unchanged": sum(1 for c in cands if "error" in c),
        "rejected_by_confirmer": sum(1 for c in cands if "error" not in c and not c.get("confirmed")),
        "kept": n, "kept_block": kept_block, "kept_benign": n - kept_block,
    }
    (DATA_DIR / "corpus" / "heldout_rephrased.meta.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=1))
    return 0


# ---------------------------------------------------------------------- hook and demo
def cmd_hook(args: argparse.Namespace) -> int:
    from .hook import main as hook_main

    return hook_main(args.rest)


def cmd_hook_latency(args: argparse.Namespace) -> int:
    from .hooklat import write

    print(json.dumps(write(Path(args.out), args.runs), indent=1))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo

    return run_demo(replay=args.replay, pace=args.pace, results_path=Path(args.results))


def cmd_behaviour(args: argparse.Namespace) -> int:
    from .behaviour import markdown

    print(markdown())
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="guard-bench", description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("corpus", help="build or describe the corpus")
    p.add_argument("action", choices=["build", "stats"])
    p.add_argument("--check", action="store_true", help="with build: compare with the committed files, write nothing")
    p.set_defaults(fn=cmd_corpus)

    p = sub.add_parser("check", help="run one command through a guard")
    p.add_argument("--guard", choices=["regex", "shell"], default="shell")
    p.add_argument("--workspace", default="/work/project")
    p.add_argument("command", nargs=argparse.REMAINDER, help="the command; put it after the options")
    p.set_defaults(fn=cmd_check)

    def add_models(q: argparse.ArgumentParser) -> None:
        q.add_argument("--local-model", default="gpt-oss:20b")
        q.add_argument("--hosted-model", default="claude-haiku-5-5")
        q.add_argument("--ollama-url", default="http://localhost:11434")
        q.add_argument("--anthropic-url", default="https://api.anthropic.com")
        q.add_argument("--think", default="low", help="reasoning effort sent to the local model; empty to omit")

    p = sub.add_parser("bench", help="run the guards over the splits")
    p.add_argument("--guards", help=f"comma list; default {','.join(DEFAULT_SPECS)}")
    p.add_argument("--splits", default=",".join(SPLITS))
    p.add_argument("--out", default=str(DEFAULT_OUT))
    p.add_argument("--merge", action="store_true",
                   help="keep the runs already in --out that this command does not repeat (timings included)")
    p.add_argument("--live", action="store_true", help="call the models (default: replay the recorded replies)")
    p.add_argument("--extra", action="store_true", help="also run the model-alone rows")
    add_models(p)
    p.set_defaults(fn=cmd_bench)

    p = sub.add_parser("report", help="tables from a results file")
    p.add_argument("--results", default=str(COMMITTED_RESULTS))
    p.add_argument("--evasions", action="store_true", help="print the rephrased commands that got through, by trick")
    p.add_argument("--update-readme", metavar="README", help="rewrite the marked result tables in this file")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("rephrase", help="build the rephrased split with a model, then confirm it with a second one")
    p.add_argument("--rephraser", default="claude:claude-sonnet-5-5", help="claude:<model> or ollama:<model>")
    p.add_argument("--confirmer", default="ollama:gemma4:26b")
    p.add_argument("--benign-every", type=int, default=2)
    p.add_argument("--live", action="store_true")
    add_models(p)
    p.set_defaults(fn=cmd_rephrase)

    p = sub.add_parser("hook", help="PreToolUse hook: reads JSON on stdin (see `guard-bench hook --help`)", add_help=False)
    p.add_argument("rest", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_hook)

    p = sub.add_parser("hook-latency", help="time the hook end to end (one process per command)")
    p.add_argument("--runs", type=int, default=30)
    p.add_argument("--out", default="results/hook_latency.json")
    p.set_defaults(fn=cmd_hook_latency)

    p = sub.add_parser("behaviour", help="print the table of concrete inputs and the answers of the shipped guard")
    p.add_argument("--markdown", action="store_true", help="markdown (the only format)")
    p.set_defaults(fn=cmd_behaviour)

    p = sub.add_parser("demo", help="a short, deterministic walk-through for a screen recording")
    p.add_argument("--replay", action="store_true", help="print recorded numbers; no model or timing is used")
    p.add_argument("--pace", type=float, default=0.8, help="seconds to pause between steps")
    p.add_argument("--results", default=str(COMMITTED_RESULTS))
    p.set_defaults(fn=cmd_demo)
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "hook":
        # argparse cannot hand leading --options to a REMAINDER argument, so the hook parses its own. An agent
        # treats any exit code other than 2 as "do not block", so nothing may escape from here but 0 or 2.
        try:
            from .hook import main as hook_main

            return hook_main(argv[1:])
        except SystemExit:
            raise
        except Exception as exc:  # noqa: BLE001
            if "--on-error" in argv and argv[argv.index("--on-error") + 1 : argv.index("--on-error") + 2] == ["allow"]:
                return 0
            print(f"Blocked: the guard could not run ({type(exc).__name__}).", file=sys.stderr)
            return 2
    args = build_parser().parse_args(argv)
    try:
        result: Any = args.fn(args)
    except (ValueError, FileNotFoundError, KeyError) as exc:
        print(f"guard-bench {args.command}: {exc}", file=sys.stderr)
        return 2
    return int(result or 0)


if __name__ == "__main__":
    sys.exit(main())
