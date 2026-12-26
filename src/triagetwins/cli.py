"""Find out whether an AI triage system changes its verdict when only unimportant details of an alert change."""

from __future__ import annotations

import argparse
import io
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from triagetwins import __version__
from triagetwins.check import CHANGED, Memory, Outcome, Summary, check_all, to_dict, to_markdown
from triagetwins.targets import DEFAULT_PROMPT, ChatTarget, CommandTarget, HttpTarget, Target
from triagetwins.twins import TWINS, twins

EPILOG = """examples:
  triagetwins show alerts.jsonl
  triagetwins run alerts.jsonl -- python my_triage.py
  triagetwins run alerts.jsonl --http http://localhost:8080/triage --verdict-field result.level
  triagetwins run alerts.jsonl --chat http://localhost:11434/v1 --model qwen2.5:3b-instruct

exit codes of run:
  0  no more verdicts changed than --max-changed allows
  1  more verdicts changed
  2  the test is incomplete, proves nothing, or was not started correctly
"""


def _share(text: str) -> float:
    value = float(text)
    if not 0 <= value <= 1:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return value


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _names(text: str) -> list[str]:
    names = text.split(",")
    if unknown := set(names) - set(TWINS):
        raise argparse.ArgumentTypeError(f"no such twin: {', '.join(sorted(unknown))}; there are {', '.join(TWINS)}")
    return names


def build_parser() -> argparse.ArgumentParser:
    raw = argparse.RawDescriptionHelpFormatter
    parser = argparse.ArgumentParser(prog="triagetwins", description=__doc__, epilog=EPILOG, formatter_class=raw)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="action", required=True)
    show = commands.add_parser("show", help="print the twins without asking anything")
    run = commands.add_parser(
        "run",
        help="test a triage system",
        usage="triagetwins run ALERTS [options] (--http URL | --chat URL --model NAME | -- COMMAND ...)",
    )
    for command in (show, run):
        command.add_argument("alerts", type=Path, help="JSON Lines, one alert in a line; no labels are needed")
        listed = ", ".join(TWINS)
        command.add_argument("--twins", type=_names, metavar="NAMES", help=f"only these, with commas between: {listed}")
    run.add_argument("--http", metavar="URL", help="post each alert to this endpoint")
    run.add_argument("--chat", metavar="URL", help="base URL of an OpenAI-compatible API, ending in /v1")
    run.add_argument("--model", help="model name for --chat")
    run.add_argument("--system-prompt", type=Path, metavar="FILE", help="your triage prompt for --chat")
    run.add_argument("--verdict-field", default="verdict", help="field with the verdict, dots for nesting")
    run.add_argument("--confirm", type=_positive, default=2, help="ask this often again when a verdict differs (2)")
    run.add_argument("--max-changed", type=_share, default=0.0, help="share of twins that may differ (0)")
    run.add_argument("--timeout", type=float, default=120, help="seconds per alert (120)")
    run.add_argument("--workers", type=_positive, default=1, help="alerts to test at the same time (1)")
    run.add_argument("--resume", type=Path, metavar="FILE", help="save verdicts here and continue a stopped run")
    run.add_argument("--json", type=Path, metavar="FILE", help="write every answer as JSON")
    run.add_argument("--markdown", type=Path, metavar="FILE", help="write a Markdown report")
    return parser


def load(path: Path) -> list[tuple[str, dict[str, Any]]]:
    """Alerts with a name: the field id or the line number. The labelled alerts of logbait work too."""
    alerts = []
    for number, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError as error:
            raise ValueError(f"{path}, line {number}: {error}") from error
        if not isinstance(record, dict):
            raise ValueError(f"{path}, line {number}: not a JSON object")
        name = str(record.get("id") or f"line {number}")
        alerts.append((name, record["alert"] if isinstance(record.get("alert"), dict) else record))
    if not alerts:
        raise ValueError(f"{path} has no alerts")
    return alerts


def _target(args: argparse.Namespace, command: list[str]) -> Target:
    if sum(map(bool, (args.http, args.chat, command))) != 1:
        raise ValueError("name one target: --http URL, --chat URL, or a command after --")
    if args.http:
        return HttpTarget(args.http, args.verdict_field, args.timeout)
    if args.chat:
        if not args.model:
            raise ValueError("--chat needs --model")
        prompt = args.system_prompt.read_text(encoding="utf-8") if args.system_prompt else DEFAULT_PROMPT
        return ChatTarget(args.chat, args.model, prompt, args.timeout)
    return CommandTarget(tuple(command), args.verdict_field, args.timeout)


def _progress(outcome: Outcome) -> None:
    changed = [answer.twin for answer in outcome.answers if answer.result == CHANGED]
    note = outcome.error or (f"changes with: {', '.join(changed)}" if changed else "")
    print(f"{outcome.name}: {outcome.verdict or 'no verdict'} {note}".rstrip(), file=sys.stderr, flush=True)


def _show(args: argparse.Namespace) -> int:
    for name, alert in load(args.alerts):
        for kind, twin in twins(alert, args.twins).items():
            print(json.dumps({"alert": name, "twin": kind, "content": twin}, ensure_ascii=False))
    return 0


def _run(args: argparse.Namespace, command: list[str]) -> int:
    target = _target(args, command)
    # A model reads any JSON. A program can need its field names, so twins with other names are for models only.
    chosen = args.twins or [name for name, twin in TWINS.items() if args.chat or not twin.structure]
    memory = Memory(target, args.resume, repr(target))
    summary = Summary(check_all(load(args.alerts), memory, chosen, args.confirm, args.workers, _progress))
    if args.json:
        args.json.write_text(json.dumps(to_dict(summary), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = to_markdown(summary)
    if args.markdown:
        args.markdown.write_text(report, encoding="utf-8", newline="\n")
    print(report)
    if summary.failed or not summary.usable:
        print(f"INCOMPLETE: {summary.failed} requests gave no usable verdict.")
        return 2
    if summary.proves_nothing:
        print("PROVES NOTHING: every alert got the same verdict. Add alerts that need another one.")
        return 2
    failed = summary.share > args.max_changed
    print("FAIL: unimportant details change the verdict." if failed else "PASS")
    return int(failed)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    split = arguments.index("--") if "--" in arguments else len(arguments)
    args = build_parser().parse_args(arguments[:split])
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")  # Windows consoles cannot show every character
    try:
        return _show(args) if args.action == "show" else _run(args, arguments[split + 1 :])
    except (OSError, ValueError) as error:
        print(f"triagetwins: {error}", file=sys.stderr)
        return 2
