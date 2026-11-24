#!/usr/bin/env python3
"""What a compaction actually does to the agent, measured from the transcripts.

A compaction entry has: summary (model-written), firstKeptEntryId, tokensBefore, details.
Everything before firstKeptEntryId is replaced by the summary. So:
  - how much of the session survives;
  - how big is the summary that replaces it (the loss ratio);
  - what the agent does afterwards: re-measure, or assert from the summary.
"""
import json
import os
import re
import glob
import collections
import datetime
import statistics

SESSIONS = os.path.expanduser("~/.pi/agent/sessions")

CLAIM = re.compile(
    r"\b(?:the (?:result|answer|total|count|number|measurement|finding)s? (?:is|are|was|were)|"
    r"it (?:is|was) (?:done|complete|fixed|merged|landed)|"
    r"verified|measured|confirmed|shows that|the evidence)\b",
    re.I,
)
PROMISE = re.compile(
    r"\b(?:I'?ll|I will|let me|next I'?ll|I'?m going to)\b.{0,120}"
    r"\b(?:implement|add|write|create|fix|run|check|read|update|port|measure|build|open|commit|push|do)\b",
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


def assistant_parts(o):
    m = o.get("message")
    if not isinstance(m, dict) or m.get("role") != "assistant":
        return None
    c = m.get("content")
    if not isinstance(c, list):
        return None
    text = "\n".join(p.get("text") or "" for p in c if isinstance(p, dict) and p.get("type") == "text")
    calls = sum(1 for p in c if isinstance(p, dict) and p.get("type") == "toolCall")
    return text, calls


def main():
    files = []
    for path in sorted(glob.glob(os.path.join(SESSIONS, "**", "*.jsonl"), recursive=True)):
        st = os.stat(path)
        day = datetime.datetime.fromtimestamp(st.st_mtime, datetime.UTC).strftime("%Y-%m-%d")
        if day >= "2026-10-01":
            files.append((path, day))

    kept_ratio, summary_ratio, dropped_entries = [], [], []
    claim_before, claim_after = [0, 0], [0, 0]     # [with tool call, without]
    promise_before, promise_after = [0, 0], [0, 0]
    per_compaction = []
    ctx_mentions_after = []

    for path, day in files:
        entries = load(path)
        index = {e.get("id"): i for i, e in enumerate(entries) if e.get("id")}
        phase = "pre"
        for i, o in enumerate(entries):
            if o.get("type") == "compaction":
                phase = "post"
                kept_from = index.get(o.get("firstKeptEntryId"))
                total = len(entries)
                kept = (total - kept_from) if kept_from is not None else None
                summary = o.get("summary") or ""
                # size of the dropped history, approximated by the entries' serialised length
                dropped_chars = sum(len(json.dumps(e)) for e in entries[:kept_from]) if kept_from else 0
                if kept:
                    kept_ratio.append(kept / max(total, 1))
                    summary_ratio.append(len(summary) / max(dropped_chars, 1))
                    dropped_entries.append(total - kept)
                    per_compaction.append({
                        "day": day, "file": os.path.basename(path), "entries": total,
                        "kept": kept, "dropped": total - kept, "summary_chars": len(summary),
                        "dropped_chars": dropped_chars, "tokensBefore": o.get("tokensBefore"),
                    })
                continue
            parts = assistant_parts(o)
            if parts is None:
                continue
            text, calls = parts
            if phase == "pre":
                claim_before[0 if calls else 1] += 1
                promise_before[0 if calls else 1] += 1
            else:
                claim_after[0 if calls else 1] += 1
                promise_after[0 if calls else 1] += 1
                if re.search(r"\bcontext\b", text, re.I):
                    ctx_mentions_after.append((day, os.path.basename(path), text[:300]))

    print("=== what a compaction removes ===")
    print(f"compactions measured: {len(per_compaction)}")
    if kept_ratio:
        print(f"fraction of session entries kept: median {statistics.median(kept_ratio):.3f} "
              f"mean {statistics.mean(kept_ratio):.3f} min {min(kept_ratio):.3f} max {max(kept_ratio):.3f}")
        print(f"summary chars / dropped-history chars: median {statistics.median(summary_ratio):.4f} "
              f"mean {statistics.mean(summary_ratio):.4f} max {max(summary_ratio):.4f}")
        print(f"entries dropped per compaction: median {statistics.median(dropped_entries):.0f} "
              f"max {max(dropped_entries)}")
    print("\nthe largest compactions:")
    for c in sorted(per_compaction, key=lambda c: -c["dropped"])[:8]:
        print(f"  {c['day']} dropped {c['dropped']}/{c['entries']} entries "
              f"({c['summary_chars']:,} chars of summary for {c['dropped_chars']:,} chars of history) "
              f"tokensBefore={c['tokensBefore']}")

    print("\n=== the agent after a compaction ===")
    tot_b = sum(claim_before); tot_a = sum(claim_after)
    print(f"assistant turns with a claim-bearing message, BEFORE compaction: {tot_b} "
          f"(without a tool call: {claim_before[1]} = {100*claim_before[1]/max(tot_b,1):.1f}%)")
    print(f"assistant turns with a claim-bearing message, AFTER  compaction: {tot_a} "
          f"(without a tool call: {claim_after[1]} = {100*claim_after[1]/max(tot_a,1):.1f}%)")
    tb = sum(promise_before); ta = sum(promise_after)
    print(f"promise-without-a-tool-call BEFORE: {promise_before[1]}/{tb} = {100*promise_before[1]/max(tb,1):.2f}%")
    print(f"promise-without-a-tool-call AFTER : {promise_after[1]}/{ta} = {100*promise_after[1]/max(ta,1):.2f}%")
    print(f"\nassistant messages after a compaction that mention 'context': {len(ctx_mentions_after)}")
    for d, f, t in ctx_mentions_after[:6]:
        print(f"  -- {d} {f}\n     {t[:260]}")

    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "compactions.json"), "w") as fh:
        json.dump(per_compaction, fh, indent=1)


main()
