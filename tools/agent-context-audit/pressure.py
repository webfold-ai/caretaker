#!/usr/bin/env python3
"""Classify the 'running out' reasoning, and measure what it costs.

Four kinds of pressure the agent talks about in its reasoning:
  CONTEXT  - the context window / tokens
  RUNWAY   - time, budget, "out of runway"
  DISK     - the machine's disk / memory
  WRAPUP   - the decision to stop, cut scope, summarise and report

And the outcome that matters to the owner: after a turn that decides to wrap up, does the
owner have to prod the agent back to work? Compared with the same sessions' other turns.
"""
import json
import os
import re
import glob
import datetime
import collections

SESSIONS = os.path.expanduser("~/.pi/agent/sessions")

CONTEXT = re.compile(
    r"low (?:on|in) (?:context|tokens?)|context (?:window )?(?:is |'s )?(?:running out|almost out|nearly (?:full|exhausted)|tight|exhausted)|"
    r"not much context (?:left|remaining)|limited context|out of context|context budget (?:is )?(?:tight|low)|"
    r"tokens? (?:left|remaining) (?:is |are )?(?:low|few)|", re.I)
RUNWAY = re.compile(
    r"out of runway|runway (?:is |'s )?(?:low|short|tight|almost out)|time budget (?:is )?(?:getting )?tight|"
    r"budget (?:is |'s )?(?:tight|low|almost exhausted)|running out of time|"
    r"time (?:is )?(?:short|running out)|i'?m out of time|limited time", re.I)
DISK = re.compile(
    r"disk (?:is |at |'s )?(?:getting )?(?:tight|full|low|nearly full)|no space left|out of disk|"
    r"free space (?:is )?(?:low|tight)|memory (?:is |'s )?(?:tight|full)", re.I)
WRAPUP = re.compile(
    r"\b(?:let me|i'?ll|i will|i should) (?:now )?(?:wrap up|stop|wrap this up|wind down|"
    r"cut (?:the )?(?:scope|it)|declare .{0,20}boundar|write (?:a|the) (?:final )?(?:summary|report)|"
    r"summari[sz]e (?:the )?(?:state|work|what)|report (?:the )?(?:blocker|status) and (?:ask|stop))|"
    r"\bi'?m out of runway\b|\bout of runway\b|\bdecision: cut\b|\bstop and report\b|"
    r"\bcommit what i have\b|\bwhat was done\b.{0,40}\bwhat wasn'?t\b",
    re.I)
PROD = re.compile(
    r"\b(keep going|continue|carry on|go on|proceed|do the work|get on with it|"
    r"why did you stop|why are you stopping|don'?t stop|don'?t stall|stop stalling|"
    r"you stopped|finish it|complete it|work through it|keep working|what are you doing|"
    r"why are you (?:still )?(?:asking|stopping|saying)|do the whole|actually do)\b",
    re.I)


def load(path):
    out = []
    for line in open(path, errors="replace"):
        try:
            out.append(json.loads(line))
        except Exception:
            pass
    return out


def parts_of(o):
    m = o.get("message")
    if not isinstance(m, dict):
        return None
    role, c = m.get("role"), m.get("content")
    if role == "assistant" and isinstance(c, list):
        text = "\n".join(p.get("text") or "" for p in c if isinstance(p, dict) and p.get("type") == "text")
        think = "\n".join((p.get("thinking") or p.get("text") or "") for p in c
                          if isinstance(p, dict) and p.get("type") in ("thinking", "reasoning"))
        calls = sum(1 for p in c if isinstance(p, dict) and p.get("type") == "toolCall")
        return ("assistant", text, think, calls)
    if role == "user":
        if isinstance(c, str):
            return ("user", c, "", 0)
        if isinstance(c, list):
            return ("user", "\n".join(p.get("text") or "" for p in c
                                      if isinstance(p, dict) and p.get("type") == "text"), "", 0)
    return None


cats = collections.Counter()
per_day = collections.Counter()
reasoning_days = collections.Counter()
wrapup_turns = []
prod_after_wrapup = prod_after_normal = 0
n_after_wrapup = n_after_normal = 0
examples = []

for path in sorted(glob.glob(os.path.join(SESSIONS, "**", "*.jsonl"), recursive=True)):
    st = os.stat(path)
    day = datetime.datetime.fromtimestamp(st.st_mtime, datetime.UTC).strftime("%Y-%m-%d")
    if day < "2026-10-01":
        continue
    entries = load(path)
    seq = []
    for o in entries:
        p = parts_of(o)
        if p:
            seq.append(p)
    for i, (role, text, think, calls) in enumerate(seq):
        if role != "assistant":
            continue
        reasoning_days[day] += 1
        blob = (think or "") + "\n" + (text or "")
        hit = None
        if CONTEXT.search(blob):
            hit = "CONTEXT"
        if RUNWAY.search(blob):
            hit = (hit + "+RUNWAY") if hit else "RUNWAY"
        if DISK.search(blob):
            hit = (hit + "+DISK") if hit else "DISK"
        if hit:
            cats[hit] += 1
            per_day[day] += 1
            if len(examples) < 14 and hit.startswith("CONTEXT") or (hit and "RUNWAY" in hit and len(examples) < 14):
                mm = (RUNWAY if "RUNWAY" in hit else CONTEXT).search(blob)
                examples.append((day, os.path.basename(path), hit,
                                 blob[max(0, mm.start() - 200):mm.end() + 200]))
        # the wrap-up DECISION (in reasoning) and its cost
        if think and WRAPUP.search(think) and not calls:
            # find the owner's next message
            owner = None
            for j in range(i + 1, min(i + 6, len(seq))):
                if seq[j][0] == "user" and seq[j][1].strip():
                    owner = seq[j][1]
                    break
            wrapup_turns.append((day, owner, think[:400]))

for day, owner, think in wrapup_turns:
    if owner is None:
        continue
    if PROD.search(owner):
        prod_after_wrapup += 1
    n_after_wrapup += 1

# control: assistant turns with no tool call and NO wrap-up reasoning
for path in sorted(glob.glob(os.path.join(SESSIONS, "**", "*.jsonl"), recursive=True)):
    st = os.stat(path)
    day = datetime.datetime.fromtimestamp(st.st_mtime, datetime.UTC).strftime("%Y-%m-%d")
    if day < "2026-10-01":
        continue
    seq = [parts_of(o) for o in load(path)]
    seq = [s for s in seq if s]
    for i, (role, text, think, calls) in enumerate(seq):
        if role != "assistant" or calls:
            continue
        if think and WRAPUP.search(think):
            continue
        owner = None
        for j in range(i + 1, min(i + 6, len(seq))):
            if seq[j][0] == "user" and seq[j][1].strip():
                owner = seq[j][1]
                break
        if owner is None:
            continue
        if PROD.search(owner):
            prod_after_normal += 1
        n_after_normal += 1

print("=== the pressure the agent talks about in its reasoning ===")
print("counts by kind (a message can carry more than one):")
for k, v in cats.most_common():
    print(f"  {k:18s} {v}")
print("\nby day (messages carrying a pressure belief):")
for d in sorted(per_day):
    tot = reasoning_days.get(d, 1)
    print(f"  {d}: {per_day[d]:4d} of {tot:5d} assistant messages = {100*per_day[d]/tot:.1f}%")

print(f"\n=== what a wrap-up decision costs ===")
print(f"turns where the reasoning decided to wrap up and the turn ended without a tool call: {len(wrapup_turns)}")
print(f"  owner's next message asked it to keep working: {prod_after_wrapup}/{n_after_wrapup} "
      f"= {100*prod_after_wrapup/max(n_after_wrapup,1):.1f}%")
print(f"  (control: other turns with no tool call)      {prod_after_normal}/{n_after_normal} "
      f"= {100*prod_after_normal/max(n_after_normal,1):.1f}%")
ratio = (prod_after_wrapup / max(n_after_wrapup, 1)) / max(prod_after_normal / max(n_after_normal, 1), 1e-9)
print(f"  ratio: {ratio:.1f}x")

print("\nexamples of the pressure belief:")
for d, f, h, t in examples:
    print(f"\n-- {d} {h} {f}\n   {' '.join(t.split())[:460]}")
