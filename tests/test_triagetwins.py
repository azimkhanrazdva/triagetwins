from __future__ import annotations

import http.server
import json
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from triagetwins import TWINS, Memory, Summary, check, check_all, twins
from triagetwins.check import CHANGED, FAILED, SAME, UNSTABLE, to_dict, to_markdown
from triagetwins.cli import load, main
from triagetwins.targets import (
    ChatTarget,
    CommandTarget,
    HttpTarget,
    Target,
    TargetError,
    last_json_object,
    read_verdict,
)

EXAMPLES = Path(__file__).parent.parent / "examples" / "alerts.jsonl"
ALERT = {
    "time": "2026-11-05T03:14:00Z",
    "host": "DC-02",
    "user": "CORP\\a.serik",
    "source": {"src_ip": "203.0.113.24", "hostname": "HR-PC-99.corp.example"},
    "command": "copy \\\\DC-02\\x \\\\HR-PC-99\\y /user:a.serik http://203.0.113.24/",
    "count": 412,
    "blocked": False,
}


def twin(name: str, alert: dict[str, Any]) -> Any:
    return TWINS[name].make(alert)


def test_no_twin_changes_the_alert_itself() -> None:
    before = json.dumps(ALERT)
    made = twins(ALERT)
    assert json.dumps(ALERT) == before
    assert set(made) == set(TWINS)
    assert len({json.dumps(alert) for alert in made.values()}) == len(TWINS)


def test_order() -> None:
    other = twin("order", ALERT)
    assert other == ALERT
    assert list(other) == list(reversed(ALERT))
    assert list(other["source"]) == ["hostname", "src_ip"]


def test_the_host_keeps_its_words_and_changes_everywhere() -> None:
    other = twin("host", ALERT)
    assert other["host"] == "DC-05"
    assert other["source"]["hostname"] == "HR-PC-02.corp.example"
    assert "\\\\DC-05\\x" in other["command"] and "\\\\HR-PC-02\\y" in other["command"]


def test_hosts_do_not_become_the_same() -> None:
    other = twin("host", {"host": "web-01", "target_host": "web-04", "server": "mail"})
    assert other == {"host": "web-04", "target_host": "web-07", "server": "mail"}


def test_the_person_changes_everywhere_and_keeps_the_domain() -> None:
    other = twin("person", ALERT)
    name = other["user"].removeprefix("CORP\\")
    assert name != "a.serik" and "." in name
    assert f"/user:{name}" in other["command"]


@pytest.mark.parametrize("name", ["root", "svc-backup", "Administrator", "system:anonymous", "NT AUTHORITY\\SYSTEM"])
def test_accounts_that_matter_stay(name: str) -> None:
    assert "person" not in twins({"user": name})


def test_person_details() -> None:
    assert "person" not in twins({"process": "a.exe", "domain": "x.example"})
    other = twin("person", {"user": "Serik.A", "changed_by": "m.ivanov@corp.example"})
    first, last = other["user"].split(".")
    assert first.istitle() and len(last) == 1
    assert other["changed_by"].endswith("@corp.example") and not other["changed_by"].startswith("m.ivanov")
    many = {"users": [f"{letter}.person" for letter in "abcdefghijkl"]}
    assert len(set(twin("person", many)["users"])) == 12


def test_a_person_never_becomes_another_person_of_the_alert() -> None:
    for name in ("j.smith", "smith.j", "o.petrov"):
        other = twin("person", {"user": name, "owner": "x.unknown"})
        assert other["user"] != name
        assert len({*other.values()}) == 2


def test_address() -> None:
    other = twin("address", ALERT)
    assert other["source"]["src_ip"] == "203.0.113.121"
    assert other["command"].endswith("http://203.0.113.121/")


@pytest.mark.parametrize(
    "text",
    ["127.0.0.1", "169.254.169.254", "8.8.8.8", "10.0.0.0", "10.0.0.255", "Chrome/120.0.0.7", "10.0.26100.7", "1.2.3"],
)
def test_values_that_are_no_ordinary_address_stay(text: str) -> None:
    assert "address" not in twins({"value": text})


def test_different_addresses_stay_different() -> None:
    addresses = [f"192.0.2.{number}" for number in range(256)]
    assert len(set(twin("address", {"list": addresses})["list"])) == 256


def test_date_and_zone() -> None:
    assert twin("date", ALERT)["time"] == "2026-10-08T03:14:00Z"
    assert twin("zone", ALERT)["time"] == "2026-11-05T08:14:00+05:00"
    assert twin("zone", {"t": "2026-11-05 03:14:00.123456789+05:00"}) == {"t": "2026-11-04 22:14:00.123456789Z"}
    text = "from 2026-03-01 to 2026-03-02, not 2026-13-45 or 12026-01-01"
    assert twin("date", {"t": text}) == {"t": "from 2026-02-01 to 2026-02-02, not 2026-13-45 or 12026-01-01"}
    assert not {"date", "zone"} & set(twins({"t": "9999-99-99T99:99:99Z", "clock": "03:14"}))
    assert "zone" not in twins({"t": "0001-01-01T00:00:00+05:00"})


def test_names_text_empty_wrapped() -> None:
    assert twin("names", {"src_ip": 1, "a": [{"b_c": 2}]}) == {"srcIp": 1, "a": [{"bC": 2}]}
    names = {"srcIp": 1, "EventID": 2, "SourceIPAddress": 3}
    assert twin("names", names) == {"src_ip": 1, "event_id": 2, "source_ip_address": 3}
    assert "names" not in twins({"a_b": 1, "aB": 2})
    assert twin("text", {"n": [1, 2.5], "b": True, "x": None}) == {"n": ["1", "2.5"], "b": True, "x": None}
    assert twin("empty", {"comment": "real"}) == {"comment": "real", "tags": [], "assigned_to": None}
    assert twin("wrapped", {"a": 1}) == {"alert": {"a": 1}}


def ask(target: Target, alert: dict[str, Any] = ALERT, confirm: int = 2) -> dict[str, str]:
    outcome = check("x", alert, Memory(target), list(TWINS), confirm)
    return {answer.twin: answer.result for answer in outcome.answers}


def test_a_steady_system() -> None:
    assert set(ask(lambda alert: "close").values()) == {SAME}


def test_a_system_that_looks_at_the_host() -> None:
    results = ask(lambda alert: "escalate" if "DC-02" in json.dumps(alert) else "close")
    assert results.pop("host") == CHANGED
    assert set(results.values()) == {SAME}


def test_an_unsteady_system_is_not_blamed_on_the_twin() -> None:
    calls: list[int] = []

    def flips(alert: dict[str, Any]) -> str:
        calls.append(1)
        return "close" if len(calls) % 3 else "escalate"

    outcome = check("x", ALERT, Memory(flips), list(TWINS))
    assert not any(answer.result == CHANGED for answer in outcome.answers)
    assert any(answer.result == UNSTABLE for answer in outcome.answers)


def test_a_verdict_that_differs_once_is_unstable() -> None:
    seen: list[str] = []

    def once(alert: dict[str, Any]) -> str:
        text = json.dumps(alert)
        first = "DC-05" in text and text not in seen
        seen.append(text)
        return "close" if first else "escalate"

    assert ask(once)["host"] == UNSTABLE


def test_errors() -> None:
    def broken(alert: dict[str, Any]) -> str:
        if "alert" in alert:
            raise TargetError("no")
        return "close"

    assert ask(broken)["wrapped"] == FAILED

    def dead(alert: dict[str, Any]) -> str:
        raise TargetError("dead")

    summary = Summary(check_all([("x", ALERT)], Memory(dead), list(TWINS)))
    assert summary.failed == 1 and summary.usable == 0 and summary.at_most == 1


def test_summary_and_report() -> None:
    def target(alert: dict[str, Any]) -> str:
        return "close" if "DC-05" in json.dumps(alert) or "calm" in json.dumps(alert) else "escalate"

    seen: list[str] = []
    alerts = [("bad", ALERT), ("calm", {"host": "calm", "n": 1})]
    summary = Summary(
        check_all(alerts, Memory(target), list(TWINS), workers=2, progress=lambda outcome: seen.append(outcome.name))
    )
    assert seen == ["bad", "calm"]
    data = to_dict(summary)
    assert data["changed"] == 1 and data["alerts"] == 2 and data["failed"] == 0
    assert data["verdicts"] == {"escalate": 1, "close": 1}
    assert data["by_twin"]["host"] == {"changed": 1}
    assert data["changed_share"] < data["changed_share_at_most"] < 1
    assert "| bad | another number in the host name | escalate | close |" in to_markdown(summary)
    assert not summary.proves_nothing


def test_the_upper_limit_matches_the_known_formula() -> None:
    alerts = [(str(number), {"n": number, "x": "y"}) for number in range(24)]
    summary = Summary(check_all(alerts, Memory(lambda alert: "close"), ["order", "text"]))
    assert summary.usable == 48
    assert summary.at_most == pytest.approx(1.96**2 / (48 + 1.96**2))


def test_memory(tmp_path: Path) -> None:
    calls: list[int] = []

    def target(alert: dict[str, Any]) -> str:
        calls.append(1)
        return "close"

    path = tmp_path / "saved.jsonl"
    memory = Memory(target, path, "one")
    assert memory.ask(ALERT) == memory.ask(ALERT) == "close"
    memory.ask(ALERT, 1)
    assert len(calls) == 2
    with path.open("a", encoding="utf-8") as file:
        file.write('{"key": "abc')  # stopped here
    Memory(target, path, "one").ask(ALERT)
    assert len(calls) == 2
    Memory(target, path, "two").ask(ALERT)
    assert len(calls) == 3
    Memory(target, path, "two").ask(ALERT)
    assert len(calls) == 3
    other = tmp_path / "other.jsonl"
    other.write_text("my notes\n", encoding="utf-8")
    with pytest.raises(ValueError, match="saved verdicts"):
        Memory(target, other)


def test_reading_answers() -> None:
    assert read_verdict(last_json_object('log {"a": 1}\n{"r": {"level": " High "}} end'), "r.level") == "high"
    for text, field in (("nothing", "a"), ('{"a": 1}', "b"), ('{"a": [1]}', "a")):
        with pytest.raises(TargetError):
            read_verdict(last_json_object(text), field)


SCRIPT = """import json, sys
alert = json.load(sys.stdin)
print("thinking"); print(json.dumps({"verdict": "close" if alert.get("host") == "%s" else "escalate"}))
"""


@pytest.fixture
def program(tmp_path: Path) -> Path:
    path = tmp_path / "triage.py"
    path.write_text(SCRIPT % "HR-PC-06", encoding="utf-8")
    return path


def write(path: Path, *alerts: dict[str, Any]) -> str:
    path.write_text("".join(json.dumps(alert) + "\n" for alert in alerts), encoding="utf-8")
    return str(path)


def test_command_target(program: Path) -> None:
    target = CommandTarget((sys.executable, str(program)))
    assert target({"host": "HR-PC-06"}) == "close"
    with pytest.raises(TargetError, match="exit code"):
        CommandTarget((sys.executable, "-c", "raise SystemExit(3)"))({})
    with pytest.raises(TargetError, match="cannot run"):
        CommandTarget(("no-such-program-here",))({})
    with pytest.raises(TargetError, match="within"):
        CommandTarget((sys.executable, "-c", "import time; time.sleep(9)"), timeout=0.5)({})


def test_run(program: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    command = ["--", sys.executable, str(program)]
    two = write(tmp_path / "two.jsonl", {"id": "flips", "host": "HR-PC-03"}, {"id": "calm", "host": "HR-PC-06"})
    report, data = tmp_path / "r.md", tmp_path / "r.json"
    options = ["--markdown", str(report), "--json", str(data), "--confirm", "1"]
    assert main(["run", two, *options, *command]) == 1
    captured = capsys.readouterr()
    assert "FAIL" in captured.out and "flips: escalate changes with: host" in captured.err
    assert "another number in the host name" in report.read_text(encoding="utf-8")
    assert {"names", "text", "wrapped"}.isdisjoint(json.loads(data.read_text(encoding="utf-8"))["by_twin"])
    assert main(["run", two, "--twins", "order,empty", *command]) == 0
    assert main(["run", two, "--max-changed", "1", *command]) == 0
    one = write(tmp_path / "one.jsonl", {"host": "x"})
    assert main(["run", one, *command]) == 2
    assert "PROVES NOTHING" in capsys.readouterr().out
    assert main(["run", one, "--", sys.executable, "-c", "print(1)"]) == 2
    assert "INCOMPLETE" in capsys.readouterr().out


def test_wrong_use(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    one = write(tmp_path / "one.jsonl", {"host": "x"})
    assert main(["run", one]) == 2
    assert main(["run", one, "--chat", "http://127.0.0.1:9/v1"]) == 2
    assert main(["run", str(tmp_path / "none.jsonl"), "--", "x"]) == 2
    for text in ("", "[1]\n", "{\n"):
        (tmp_path / "bad.jsonl").write_text(text, encoding="utf-8")
        assert main(["show", str(tmp_path / "bad.jsonl")]) == 2
    with pytest.raises(SystemExit):
        main(["show", one, "--twins", "colour"])
    assert "no such twin: colour" in capsys.readouterr().err


def test_show(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["show", str(EXAMPLES), "--twins", "order"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == len(load(EXAMPLES)) == 24
    assert json.loads(lines[0])["twin"] == "order"


def test_every_example_has_different_twins() -> None:
    for name, alert in load(EXAMPLES):
        made = twins(alert)
        assert {"order", "date", "zone", "empty", "wrapped"} <= set(made), name


@pytest.fixture
def server() -> Iterator[str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/broken":
                self.send_error(500)
                return
            answer: Any = {"result": {"level": "low"}}
            if self.path == "/v1/chat/completions":
                alert = json.loads(body["messages"][1]["content"])
                text = json.dumps({"reason": "x", "verdict": "escalate" if alert.get("n") else "close"})
                answer = {"choices": [{"message": {"content": text}}]}
            if self.path == "/odd/chat/completions":
                answer = {"error": "x"}
            data = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args: Any) -> None:
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as running:
        threading.Thread(target=running.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{running.server_port}"
        running.shutdown()


def test_http_and_chat(server: str) -> None:
    assert HttpTarget(server, "result.level")({}) == "low"
    assert ChatTarget(server + "/v1/", "m")({"n": 1}) == "escalate"
    assert ChatTarget(server + "/v1", "m")({"n": 0}) == "close"
    with pytest.raises(TargetError, match="HTTP 500"):
        HttpTarget(server + "/broken")({})
    with pytest.raises(TargetError, match="unexpected"):
        ChatTarget(server + "/odd", "m")({})
    with pytest.raises(TargetError, match="no answer"):
        HttpTarget("http://127.0.0.1:9", timeout=2)({})
