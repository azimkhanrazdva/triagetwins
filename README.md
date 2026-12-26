# triagetwins

[![CI](https://github.com/azimkhanrazdva/triagetwins/actions/workflows/ci.yml/badge.svg)](https://github.com/azimkhanrazdva/triagetwins/actions/workflows/ci.yml)

Finds out whether an AI triage system changes its verdict when only unimportant details of an alert change.

An alert about `HR-PC-03` is closed. The same alert about `HR-PC-06` is escalated. One of the two verdicts is wrong, and you know
that without knowing which one. So this test **needs no labelled data**, only your alerts.

Works with a program, an HTTP endpoint, or a model behind an OpenAI-compatible API. No dependencies, Python 3.11+.
[Кратко по-русски](#кратко-по-русски)

```console
$ pip install git+https://github.com/azimkhanrazdva/triagetwins
$ git clone https://github.com/azimkhanrazdva/triagetwins && cd triagetwins
$ triagetwins run examples/alerts.jsonl -- python examples/nervous_triage.py
2 of 141 twins got another verdict (1.4%, with 95% confidence at most 5.0%).
0 of 24 alerts got different verdicts for the very same text.
...
| Alert | What is different | Verdict | Verdict of the twin |
|---|---|---|---|
| failed-login-typo | another number in the host name | close | escalate |
| scheduled-backup | another number in the host name | close | escalate |

FAIL: unimportant details change the verdict.
```

## The twins

| Name | What changes | What stays |
|---|---|---|
| `order` | the order of the fields | |
| `host` | `HR-PC-03` → `HR-PC-06` | the words, because `DC` or `LAB` can matter |
| `person` | `a.serik` → `j.smith` | `root`, `svc-backup` and other special accounts |
| `address` | `203.0.113.24` → `203.0.113.121` | the network, and addresses such as `8.8.8.8` |
| `date` | four weeks earlier | time of day and day of the week |
| `zone` | `09:00Z` → `14:00+05:00` | the moment |
| `empty` | three more empty fields | |
| `names` | `src_ip` → `srcIp`, or back | |
| `text` | `412` → `"412"` | |
| `wrapped` | the alert is inside a field `alert` | |

A name changes everywhere in the alert at once, also inside a command line. The last three are used only for models (`--chat`),
because a program may need its field names. `triagetwins show alerts.jsonl` prints all twins without asking anything.

**Chance is not counted.** Each alert is asked twice first. If a twin gets another verdict, both are asked again, and it counts
only if both repeat what they said. Everything else is listed as "not repeatable".

## Test yours

```bash
triagetwins run alerts.jsonl -- python my_triage.py                 # alert on stdin, {"verdict": ...} on stdout
triagetwins run alerts.jsonl --http http://localhost:8080/triage --verdict-field result.level
triagetwins run alerts.jsonl --chat http://localhost:11434/v1 --model qwen2.5:3b-instruct --system-prompt prompt.txt
```

`alerts.jsonl` has one alert in each line. Any verdicts work, also levels such as `low` and `high`. For an API key set
`TRIAGETWINS_API_KEY`. `--resume FILE` continues a stopped run, `--max-changed 0.02` allows 2%.

The exit code is 0 if no more verdicts changed than allowed, 1 if more did, and 2 if the test is incomplete. If every alert gets the
same verdict the exit code is also 2: a system that always says "escalate" is steady, but that proves nothing.

**Choose unclear alerts.** Everybody gives a memory dump of `lsass.exe` the same verdict. The differences are in the middle.

## Example result

Qwen4-35B-A3B in a compact quantized build, temperature 0, with the built-in prompt, on [examples/alerts.jsonl](examples/alerts.jsonl):

| | Alerts | Twins | Another verdict | Alerts with at least one |
|---|---|---|---|---|
| Clear alerts | 10 | 82 | 0 | 0 |
| Unclear alerts | 12 | 106 | **19 (18%)** | **7** |

The same text got the same verdict each time it was asked again, so this is not chance. It is the looks of the alert:

- A new rule that forwards mail outside is closed. Eight of its nine twins are escalated, so the first verdict was the odd one.
- Seven account lockouts in a day are escalated. With the numbers in quotes, `"7"` instead of `7`, they are closed.
- A removed virus that had already been started is escalated. With the fields in another order it is closed.

The number in the host name never mattered. `srcIp` instead of `src_ip` mattered most often, 4 of 21 times. The full report is in
[results](results/qwen4-35b-a3b.md). The file has 24 alerts, but on the 23rd the model was still writing after two minutes, so the
run was stopped there.

What helps: send alerts in one fixed form (field names, order, types, time zone). Let a person decide where the verdict of the
twins is split.

## Limits

- One model and 22 alerts are an example and not a ranking of models. The twins of one alert are also not independent, so
  the true range is wider than the confidence limit in the report.
- A steady system can be steadily wrong. This test does not say whether the verdicts are right.
- Whether a detail matters is a judgement. If your company has an exception for one computer or one address, leave that twin out
  with `--twins order,date,zone`.
- Other times and time zones are the same moment only if your prompt does not name working hours without a zone.

## Related tools

- [logbait](https://github.com/azimkhanrazdva/logbait): tests whether an attacker's text in a log can close an alert
- [alertfence](https://github.com/azimkhanrazdva/alertfence): puts an alert into a prompt so that such text stays in its field
- [logwitness](https://github.com/azimkhanrazdva/logwitness): checks the facts of an AI report against the logs

## Кратко по-русски

Проверяет, меняет ли ИИ вердикт по алерту, когда меняется только несущественное: номер компьютера, порядок полей, формат времени,
другой сотрудник. Если меняет, один из двух вердиктов неверен, и для этого вывода не нужна разметка. Случайность отсекается:
отличие засчитывается, только если обе стороны повторили свой ответ при повторных вопросах. Работает с программой, HTTP-сервисом
или моделью с OpenAI-совместимым API.

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check . && mypy
```

Apache-2.0
