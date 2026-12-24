"""CRA Article 14 reporting deadlines for an actively exploited vulnerability.
deadlines.py AWARE [FIX_AVAILABLE]   times in ISO 8601, e.g. 2027-01-14T09:40+01:00"""
import sys
from datetime import datetime, timedelta

aware = datetime.fromisoformat(sys.argv[1])
steps = [("early warning", aware + timedelta(hours=24)),
         ("vulnerability notification", aware + timedelta(hours=72))]
if len(sys.argv) > 2:
    fix = datetime.fromisoformat(sys.argv[2])
    # a fix that existed before you became aware: count from awareness
    # (an interpretation - confirm it with your legal advisor)
    steps.append(("final report", max(fix, aware) + timedelta(days=14)))
else:
    steps.append(("final report", "14 days after a corrective or mitigating measure is available"))
print(f"aware since                 {aware:%a %Y-%m-%d %H:%M %z}")
for name, due in steps:
    print(f"{name:27} {due:%a %Y-%m-%d %H:%M %z}" if isinstance(due, datetime)
          else f"{name:27} {due}")
