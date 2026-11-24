#!/usr/bin/env python3
"""The causal chain, counted on every real compaction:
    compaction -> the agent wraps up instead of working -> the owner has to prod it back.
The same two events are counted in the window BEFORE the compaction as the control.
"""
import json
import os
import re
import glob
import datetime
import collections

SESSIONS = os.path.expanduser("~/.pi/agent/sessions")

PROD = re.compile(
    r"\b(keep going|continue|carry on|go on|proceed|do the work|get on with it|"
    r"why did you stop|why are you stopping|don'?t stop|don'?t stall|stop stalling|"
    r"you stopped|finish it|complete it|work through it|keep working)\b",
    re.I,
)
WRAPUP = re.compile(
    r"(^|\n)\s*(#{1,4}\s*)?(status|summary|progress|where we are|state of the work|"
    r"recap|what (?:i|we)(?:'ve| have) done|done so far|next steps?)\b|"
    r"\b(here'?s (?:a|the) summary|to summarise|to summarize)\b",
    re.I,
)


def load(path):
    out = []
    for line in open(path, errors="replace"):
        try:
            out.append(json.loads(line))
        except Exception:
            pass
    return out


def assistant_msg(o):
    m = o.get("message")
    if not isinstance(m, dict) or m.get("role") != "assistant":
        return None
    c = m.get("content")
    if not isinstance(c, list):
        return None
    text = "\n".join(p.get("text") or "" for p in c if isinstance(p, dict) and p.get("type") == "text")
    calls = sum(1 for p in c if isinstance(p, dict) and p.get("type") == "toolCall")
    return text, calls


def user_text(o):
    m = o.get("message")
    if not isinstance(m, dict) or m.get("role") != "user":
        return None
    c = m.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(p.get("text") or "" for p in c if isinstance(p, dict) and p.get("type") == "text")
    return None


rows = []
for path in sorted(glob.glob(os.path.join(SESSIONS, "**", "*.jsonl"), recursive=True)):
    st = os.stat(path)
    day = datetime.datetime.fromtimestamp(st.st_mtime, datetime.UTC).strftime("%Y-%m-%d")
    if day < "2026-10-01":
        continue
    entries = load(path)
    comp_idx = [i for i, e in enumerate(entries) if e.get("type") == "compaction"]
    if not comp_idx:
        continue
    # for each compaction: the assistant turn right after it, and the owner's next message
    for ci in comp_idx:
        after = None
        owner = None
        for j in range(ci + 1, min(ci + 40, len(entries))):
            a = assistant_msg(entries[j])
            if a is not None:
                after = (j - ci, a[0], a[1])
                break
        if after is not None:
            for j in range(after[0] + ci + 1, min(after[0] + ci + 25, len(entries))):
                u = user_text(entries[j])
                if u and u.strip():
                    owner = u
                    break
        # control: the assistant turn right BEFORE the compaction
        before = None
        for j in range(ci - 1, max(ci - 40, -1), -1):
            a = assistant_msg(entries[j])
            if a is not None:
                before = (a[0], a[1])
                break
        rows.append({
            "day": day, "file": os.path.basename(path),
            "after_text": after[1] if after else None,
            "after_calls": after[2] if after else None,
            "after_gap": after[0] if after else None,
            "owner_next": owner,
            "before_text": before[0] if before else None,
            "before_calls": before[1] if before else None,
        })

print(f"compactions analysed: {len(rows)}")
if not rows:
    raise SystemExit

def stats(key, sel):
    n = len(sel)
    calls = sum(1 for r in sel if r[key + "_calls"])
    wrap = sum(1 for r in sel if r.get(key + "_text") and WRAPUP.search(r[key + "_text"]))
    return n, calls, wrap

for name, sel in (("the turn AFTER compaction", rows),):
    n, calls, wrap = stats("after", sel)
    print(f"\n{name} (n={n}):")
    print(f"  made a tool call (kept working): {calls} = {100*calls/max(n,1):.1f}%")
    print(f"  wrapped up (status/summary shaped): {wrap} = {100*wrap/max(n,1):.1f}%")

n, calls, wrap = stats("before", rows)
print(f"\nthe turn BEFORE compaction (control, same sessions) (n={n}):")
print(f"  made a tool call (kept working): {calls} = {100*calls/max(n,1):.1f}%")
print(f"  wrapped up (status/summary shaped): {wrap} = {100*wrap/max(n,1):.1f}%")

prods = [r for r in rows if r["owner_next"] and PROD.search(r["owner_next"])]
print(f"\nowner had to prod the agent after a compaction: {len(prods)}/{len(rows)} "
      f"= {100*len(prods)/max(len(rows),1):.1f}%")
for r in prods[:10]:
    print(f"  {r['day']}: {re.sub(r'\\s+', ' ', r['owner_next'])[:150]}")

print("\nthe assistant's first words after a compaction:")
for r in rows[:14]:
    t = (r["after_text"] or "")[:170].replace("\n", " ")
    print(f"  [{r['day']}] calls={r['after_calls']} gap={r['after_gap']} :: {t}")
