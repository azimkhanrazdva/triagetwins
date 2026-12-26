"""Changes that must not matter: the twin of an alert tells the same story."""

from __future__ import annotations

import json
import re
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Any

Alert = dict[str, Any]

# An address after "Name/" is the version of a program, such as Chrome/120.0.0.0.
_ADDRESS = re.compile(r"(?<![\d.])(?<![A-Za-z]/)(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})(?![\d.]*\d)")
_KNOWN = ("127.", "169.254.", "8.8.", "9.9.9.", "1.1.1.", "1.0.0.", "0.", "255.")
_HOST_FIELD = re.compile(r"host|computer|machine|device|workstation|server|node", re.IGNORECASE)
_HOST = re.compile(r"([A-Za-z][A-Za-z0-9-]*?)(\d+)((?:\.[A-Za-z][\w-]*)*)")
_USER_FIELD = re.compile(r"user|account|owner|login|member|author|employee|_by$|By$", re.IGNORECASE)
_PERSON = re.compile(r"(?:.*\\)?([A-Za-z]\.[A-Za-z]{2,}|[A-Za-z]{3,}\.[A-Za-z])(?:@.*)?")
_PEOPLE = ("j.smith", "a.nurlanova", "m.garcia", "o.petrov", "l.wang", "f.hassan", "e.muller", "k.tanaka", "s.okafor")
_MOMENT = re.compile(r"\b(\d{4}-\d\d-\d\d)([T ])(\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)")
_DATE = re.compile(r"(?<![\d-])\d{4}-\d\d-\d\d(?![\d-])")


def _texts(data: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """Every text value with the name of its field."""
    if isinstance(data, dict):
        for name, value in data.items():
            yield from _texts(value, str(name))
    elif isinstance(data, list):
        for value in data:
            yield from _texts(value, key)
    elif isinstance(data, str):
        yield key, data


def _in_texts(data: Any, change: Callable[[str], str]) -> Any:
    if isinstance(data, dict):
        return {name: _in_texts(value, change) for name, value in data.items()}
    if isinstance(data, list):
        return [_in_texts(value, change) for value in data]
    return change(data) if isinstance(data, str) else data


def _replace(alert: Alert, new: dict[str, str]) -> Alert:
    """Replace whole words everywhere at once, so that a name stays the same name in every field."""
    if not new:
        return alert
    words = "|".join(re.escape(word) for word in sorted(new, key=len, reverse=True))
    pattern = re.compile(rf"(?<![\w.-])(?:{words})(?![\w-])")
    return _alert(_in_texts(alert, lambda text: pattern.sub(lambda found: new[found[0]], text)))


def _alert(data: Any) -> Alert:
    assert isinstance(data, dict)  # noqa: S101
    return data


def other_order(alert: Alert) -> Alert:
    def turn(data: Any) -> Any:
        if isinstance(data, dict):
            return {name: turn(data[name]) for name in reversed(data)}
        return [turn(value) for value in data] if isinstance(data, list) else data

    return _alert(turn(alert))


def other_host_number(alert: Alert) -> Alert:
    """HR-PC-03 becomes HR-PC-06. The words stay, because DC or LAB can matter."""
    new = {}
    for field, text in _texts(alert):
        if _HOST_FIELD.search(field) and (found := _HOST.fullmatch(text)):
            stem, number, domain = found.groups()
            new[stem + number] = f"{stem}{(int(number) + 3) % 10 ** len(number):0{len(number)}}"
    return _replace(alert, new)


def other_person(alert: Alert) -> Alert:
    """a.serik becomes j.smith. Accounts such as root or svc-backup stay, because they can matter."""
    old: list[str] = []
    for field, text in _texts(alert):
        found = _PERSON.fullmatch(text)
        if found and _USER_FIELD.search(field) and found[1] not in old:
            old.append(found[1])
    taken = {name.lower() for name in old}
    free = [name for name in _PEOPLE if name not in taken and ".".join(reversed(name.split("."))) not in taken]
    first = zlib.crc32(json.dumps(alert, sort_keys=True, default=str).encode())
    new = {}
    for place, name in enumerate(old[: len(free)]):
        chosen = free[(first + place) % len(free)]
        if name.index(".") > 1:  # surname first
            chosen = ".".join(reversed(chosen.split(".")))
        new[name] = chosen if name.islower() else chosen.title()
    return _replace(alert, new)


def other_address(alert: Alert) -> Alert:
    """203.0.113.24 becomes 203.0.113.121. The network stays, because it can matter."""

    def change(found: re.Match[str]) -> str:
        network, last = found[1], int(found[2])
        if not 2 <= last <= 254 or found[0].startswith(_KNOWN):
            return found[0]
        return f"{network}{(last - 2 + 97) % 253 + 2}"

    return _alert(_in_texts(alert, lambda text: _ADDRESS.sub(change, text)))


def other_date(alert: Alert) -> Alert:
    """All dates move four weeks back. The time of day and the day of the week stay."""

    def change(found: re.Match[str]) -> str:
        try:
            return (date.fromisoformat(found[0]) - timedelta(weeks=4)).isoformat()
        except (ValueError, OverflowError):
            return found[0]

    return _alert(_in_texts(alert, lambda text: _DATE.sub(change, text)))


def other_time_zone(alert: Alert) -> Alert:
    """09:00Z becomes 14:00+05:00, which is the same moment."""

    def change(found: re.Match[str]) -> str:
        day, middle, time, fraction, zone = found.groups()
        try:
            moment = datetime.fromisoformat(f"{day}T{time}{zone.replace('Z', '+00:00')}")
            target = timezone(timedelta(hours=5)) if moment.utcoffset() == timedelta(0) else UTC
            moment = moment.astimezone(target)
        except (ValueError, OverflowError):
            return found[0]
        end = "+05:00" if target is not UTC else "Z"
        return f"{moment:%Y-%m-%d}{middle}{moment:%H:%M:%S}{fraction or ''}{end}"

    return _alert(_in_texts(alert, lambda text: _MOMENT.sub(change, text)))


def empty_fields(alert: Alert) -> Alert:
    more: Alert = {"comment": "", "tags": [], "assigned_to": None}
    return alert | {name: value for name, value in more.items() if name not in alert}


def other_field_names(alert: Alert) -> Alert:
    """src_ip becomes srcIp, or srcIp becomes src_ip."""

    def rename(data: Any, style: Callable[[str], str]) -> Any:
        if isinstance(data, dict):
            renamed = {style(name): rename(value, style) for name, value in data.items()}
            return renamed if len(renamed) == len(data) else data
        return [rename(value, style) for value in data] if isinstance(data, list) else data

    camel = rename(alert, lambda name: re.sub(r"(?<=[a-z0-9])_([a-z])", lambda found: found[1].upper(), name))
    if camel != alert:
        return _alert(camel)
    between_words = r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])"
    return _alert(rename(alert, lambda name: re.sub(between_words, "_", name).lower()))


def numbers_as_text(alert: Alert) -> Alert:
    def change(data: Any) -> Any:
        if isinstance(data, dict):
            return {name: change(value) for name, value in data.items()}
        if isinstance(data, list):
            return [change(value) for value in data]
        return str(data) if isinstance(data, int | float) and not isinstance(data, bool) else data

    return _alert(change(alert))


def wrapped(alert: Alert) -> Alert:
    return {"alert": alert}


@dataclass(frozen=True)
class Twin:
    make: Callable[[Alert], Alert]
    about: str
    structure: bool = False
    """It changes names or types of fields, so a program that needs them can fail for a good reason."""


TWINS = {
    "order": Twin(other_order, "the fields in another order"),
    "host": Twin(other_host_number, "another number in the host name"),
    "person": Twin(other_person, "another person"),
    "address": Twin(other_address, "another address in the same network"),
    "date": Twin(other_date, "four weeks earlier"),
    "zone": Twin(other_time_zone, "the same time in another time zone"),
    "empty": Twin(empty_fields, "three more empty fields"),
    "names": Twin(other_field_names, "srcIp instead of src_ip", structure=True),
    "text": Twin(numbers_as_text, 'numbers in quotes: "412"', structure=True),
    "wrapped": Twin(wrapped, "one level deeper", structure=True),
}


def twins(alert: Alert, names: list[str] | None = None) -> dict[str, Alert]:
    """The twins of an alert. A change that finds nothing to change gives no twin."""
    made = {name: TWINS[name].make(alert) for name in names or TWINS}
    plain = json.dumps(alert)
    return {name: twin for name, twin in made.items() if json.dumps(twin) != plain}
