# Plan

**Goal:** know whether the verdict of an AI triage depends on the alert or on its looks, without labelled data.

- [x] **1. Twins** (`twins.py`): ten changes that keep the story of an alert.
- [x] **2. Test** (`check.py`): a changed verdict counts only if both sides repeat it.
- [x] **3. Targets** (`targets.py`): a program, an HTTP endpoint, a model behind an OpenAI-compatible API.
- [x] **4. Command** (`cli.py`): report, JSON, exit codes, a stopped run goes on where it was.
- [x] **5. Measurement** with a local model on 22 alerts, 12 of them deliberately unclear.

## Decisions

- Host names keep their words and accounts such as `root` stay, because they can change the story.
- Twins that change names or types of fields are only for models. A program may need its field names.
- If every alert gets the same verdict, the result is "proves nothing" and not "passed".

## Later

- Twins in another language.
- Opposites: one changed fact that must change the verdict.
