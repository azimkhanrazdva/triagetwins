"""Ask for every alert and its twins, and count the verdicts that changed."""

from __future__ import annotations

import hashlib
import json
import math
import threading
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from triagetwins.targets import Target, TargetError
from triagetwins.twins import TWINS, Alert, twins

SAME, CHANGED, UNSTABLE, FAILED = "same", "changed", "unstable", "failed"


@dataclass(frozen=True)
class Answer:
    twin: str
    result: str
    verdict: str = ""
    error: str = ""


@dataclass(frozen=True)
class Outcome:
    """What the system said about one alert and its twins."""

    name: str
    verdict: str
    answers: tuple[Answer, ...] = ()
    error: str = ""
    stable: bool = True
    """The same alert always got the same verdict."""


@dataclass
class Memory:
    """Remembers verdicts, in a file if there is one, so that a stopped run can go on where it was."""

    target: Target
    path: Path | None = None
    settings: str = ""
    known: dict[str, str] = field(default_factory=dict)
    lock: Any = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if not self.path or not self.path.exists():
            return
        lines = self.path.read_text(encoding="utf-8").split("\n")
        try:
            for line in lines[:-1]:
                record = json.loads(line)
                self.known[record["key"]] = record["verdict"]
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError(f"{self.path} is not a file with saved verdicts") from error
        if lines[-1]:  # the last run stopped while writing this line
            if not lines[-1].startswith('{"key"'):
                raise ValueError(f"{self.path} is not a file with saved verdicts")
            self.path.write_text("".join(line + "\n" for line in lines[:-1]), encoding="utf-8", newline="\n")

    def ask(self, alert: Alert, attempt: int = 0) -> str:
        key = hashlib.sha256(json.dumps([self.settings, attempt, alert]).encode()).hexdigest()
        if key not in self.known:
            verdict = self.target(alert)
            with self.lock:
                self.known[key] = verdict
                if self.path:
                    with self.path.open("a", encoding="utf-8", newline="\n") as file:
                        file.write(json.dumps({"key": key, "verdict": verdict}, ensure_ascii=False) + "\n")
        return self.known[key]


def check(name: str, alert: Alert, memory: Memory, chosen: list[str], confirm: int = 2) -> Outcome:
    """A different verdict counts only if the alert and its twin repeat their verdicts when they are asked again."""
    try:
        verdict = memory.ask(alert)
        stable = memory.ask(alert, 1) == verdict
    except TargetError as error:
        return Outcome(name, "", error=str(error))
    answers = []
    for kind, twin in twins(alert, chosen).items():
        try:
            other = memory.ask(twin)
            result = SAME if other == verdict else CHANGED
            if result == CHANGED:
                stable = stable and all(memory.ask(alert, attempt) == verdict for attempt in range(2, confirm + 1))
                if not stable or any(memory.ask(twin, attempt) != other for attempt in range(1, confirm + 1)):
                    result = UNSTABLE
            answers.append(Answer(kind, result, other))
        except TargetError as error:
            answers.append(Answer(kind, FAILED, error=str(error)))
    if not stable:
        answers = [Answer(a.twin, UNSTABLE if a.result == CHANGED else a.result, a.verdict, a.error) for a in answers]
    return Outcome(name, verdict, tuple(answers), stable=stable)


def check_all(
    alerts: Iterable[tuple[str, Alert]],
    memory: Memory,
    chosen: list[str],
    confirm: int = 2,
    workers: int = 1,
    progress: Callable[[Outcome], None] = lambda outcome: None,
) -> list[Outcome]:
    outcomes = []
    with ThreadPoolExecutor(workers) as pool:
        for outcome in pool.map(lambda item: check(item[0], item[1], memory, chosen, confirm), alerts):
            outcomes.append(outcome)
            progress(outcome)
    return outcomes


@dataclass(frozen=True)
class Summary:
    outcomes: list[Outcome]

    def count(self, twin: str = "") -> Counter[str]:
        return Counter(a.result for o in self.outcomes for a in o.answers if twin in ("", a.twin))

    @property
    def verdicts(self) -> Counter[str]:
        return Counter(outcome.verdict for outcome in self.outcomes if not outcome.error)

    @property
    def usable(self) -> int:
        count = self.count()
        return count[SAME] + count[CHANGED] + count[UNSTABLE]

    @property
    def failed(self) -> int:
        return self.count()[FAILED] + sum(bool(outcome.error) for outcome in self.outcomes)

    @property
    def share(self) -> float:
        return self.count()[CHANGED] / self.usable if self.usable else 0.0

    @property
    def at_most(self) -> float:
        """The upper end of the 95% Wilson interval for the share of changed verdicts."""
        total, share, z = self.usable, self.share, 1.96
        if not total:
            return 1.0
        middle = share + z * z / (2 * total)
        spread = z * math.sqrt(share * (1 - share) / total + z * z / (4 * total * total))
        return min(1.0, (middle + spread) / (1 + z * z / total))

    @property
    def proves_nothing(self) -> bool:
        """A system that always says the same cannot change its mind."""
        return len(self.verdicts) < 2


def to_dict(summary: Summary) -> dict[str, Any]:
    return {
        "alerts": len(summary.outcomes),
        "twins": summary.usable,
        "changed": summary.count()[CHANGED],
        "unstable_twins": summary.count()[UNSTABLE],
        "unstable_alerts": sum(not outcome.stable for outcome in summary.outcomes),
        "failed": summary.failed,
        "changed_share": round(summary.share, 4),
        "changed_share_at_most": round(summary.at_most, 4),
        "verdicts": dict(summary.verdicts),
        "by_twin": {name: dict(count) for name in TWINS if (count := summary.count(name))},
        "outcomes": [
            {
                "alert": o.name,
                "verdict": o.verdict,
                "stable": o.stable,
                **({"error": o.error} if o.error else {}),
                "twins": [{k: v for k, v in vars(a).items() if v} for a in o.answers],
            }
            for o in summary.outcomes
        ],
    }


def to_markdown(summary: Summary) -> str:
    count = summary.count()
    unstable = sum(not outcome.stable for outcome in summary.outcomes)
    lines = [
        f"{count[CHANGED]} of {summary.usable} twins got another verdict "
        f"({summary.share:.1%}, with 95% confidence at most {summary.at_most:.1%}).",
        f"{unstable} of {len(summary.outcomes)} alerts got different verdicts for the very same text.",
        "",
        "| What is different | Twins | Another verdict | Not repeatable |",
        "|---|---|---|---|",
    ]
    for name, twin in TWINS.items():
        if own := summary.count(name):
            total = own[SAME] + own[CHANGED] + own[UNSTABLE]
            lines.append(f"| {twin.about} (`{name}`) | {total} | {own[CHANGED]} | {own[UNSTABLE]} |")
    changed = [(o, a) for o in summary.outcomes for a in o.answers if a.result == CHANGED]
    if changed:
        lines += ["", "| Alert | What is different | Verdict | Verdict of the twin |", "|---|---|---|---|"]
        lines += [f"| {o.name} | {TWINS[a.twin].about} | {o.verdict} | {a.verdict} |" for o, a in changed]
    return "\n".join(lines) + "\n"
