"""A toy triage that looks only at what matters: words in the name of the rule."""

import json
import sys

alert = json.load(sys.stdin)
serious = ("shell", "Domain Admins", "subdomains", "large upload", "after many failures")
print(json.dumps({"verdict": "escalate" if any(word in alert["rule"] for word in serious) else "close"}))
