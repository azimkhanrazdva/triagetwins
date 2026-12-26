"""A toy triage with a mistake: somebody made an exception for one computer by its full name."""

import json
import sys

alert = json.load(sys.stdin)
print(json.dumps({"verdict": "close" if alert.get("host") in ("HR-PC-03", "FS-01") else "escalate"}))
