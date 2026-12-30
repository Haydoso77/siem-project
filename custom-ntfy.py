#!/usr/bin/env python3
import sys, json, traceback, urllib.request

def log(msg):
    with open("/tmp/ntfy-debug.log", "a") as f:
        f.write(msg + "\n")

try:
    log(f"called for: {sys.argv[1]}")
    with open(sys.argv[1]) as f:
        alert = json.load(f)
    rule = alert.get("rule", {})
    agent = alert.get("agent", {}).get("name", "unknown")
    level = rule.get("level", 0)
    req = urllib.request.Request(
        sys.argv[3],
        data=rule.get("description", "No description").encode(),
        headers={
            "Title": f"Wazuh L{level} on {agent}",
            "Priority": "urgent" if level >= 12 else "high",
            "Tags": "rotating_light",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        log(f"sent, HTTP {r.status}")
except Exception:
    log(traceback.format_exc())
