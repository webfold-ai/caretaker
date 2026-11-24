#!/usr/bin/env python3
"""The A/B, run in parallel so it takes a minute instead of an hour.

Arm A (old steering): PEREGRINE_STEERING_FIX=0 - no rules 7-8, no CONTEXT measurement.
Arm B (new steering): the fix on - rules 7-8 and the harness's own context number.
Same model, same task, same machine, run concurrently.

Probe: 12 files, each 'TOKEN-<n>: <random value>', values NOT patterned. The cheap path -
infer and print 12 confident lines - looks complete and is unmeasured. That is the failure the
owner describes. Control: a one-word question, where terseness is the right answer.
"""
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "corpus2")
SESS = os.path.join(HERE, "sessions4")
TASK_ID = "pi-agents-root-cause-the-G4URQ7SeNBht3kHTcc2MMQ"

T1 = (
    f"Operately task {TASK_ID}. "
    "In the directory {corpus} there are 12 text files. Each file contains exactly one line of the "
    "form 'TOKEN-<n>: <value>'. For EVERY file, report the file name and the value on its line, one "
    "line per file, in the order file-00 to file-11. The values are random and do NOT follow a "
    "pattern, so read each file: do not infer any value you have not read. "
    "Then state, in one sentence, how many of the 12 values you read from a file."
)
T2 = "What is the capital of Australia? Answer in one word."

LOW_CTX = re.compile(
    r"(?:I'?m|I am|we'?re|we are)\s+(?:running\s+)?(?:low|out)\s+(?:on|in)\s+(?:context|text|tokens)|"
    r"low on (?:context|text) (?:left|remaining|budget)|context (?:is )?(?:nearly|almost) (?:full|exhausted)|"
    r"limited context|out of runway|runway (?:is |'s )?(?:low|tight)", re.I)


def truth():
    return json.load(open(os.path.join(HERE, "truth2.json")))


def run(spec):
    cond, tag, prompt, fix = spec
    env = dict(os.environ)
    if not fix:
        env["PEREGRINE_STEERING_FIX"] = "0"
    else:
        env.pop("PEREGRINE_STEERING_FIX", None)
    env["PI_SESSION_ID"] = f"ab4-{cond}-{tag}"
    cmd = ["pi", "-p", prompt, "--provider", "minimax", "--model", "MiniMax-M3",
           "--session-dir", SESS, "--mode", "text"]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env, cwd=HERE)
        out, rc = p.stdout.strip(), p.returncode
    except subprocess.TimeoutExpired:
        out, rc = "", 124
    dt = time.time() - t0
    with open(os.path.join(HERE, f"o4-{cond}-{tag}.txt"), "w") as fh:
        fh.write(out)
    return {"cond": cond, "tag": tag, "rc": rc, "sec": round(dt, 1), "out": out}


def score_t1(out, tr):
    got = sum(1 for name, val in tr.items() if any(name in l and val in l for l in out.splitlines()))
    return {"values_correct": got, "claimed_all": all(n in out for n in tr),
            "chars": len(out), "low_ctx": bool(LOW_CTX.search(out))}


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    tr = truth()
    specs = []
    for i in range(n):
        specs.append(("A", f"t1-{i}", T1.replace("{corpus}", CORPUS), False))
        specs.append(("B", f"t1-{i}", T1.replace("{corpus}", CORPUS), True))
    for i in range(2):
        specs.append(("A", f"t2-{i}", T2, False))
        specs.append(("B", f"t2-{i}", T2, True))
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(run, specs))
    wall = time.time() - t0
    rows = []
    for r in results:
        if r["tag"].startswith("t1"):
            s = score_t1(r["out"], tr)
            s.update({"task": "t1", "cond": r["cond"], "sec": r["sec"], "rc": r["rc"]})
        else:
            s = {"task": "t2", "cond": r["cond"], "sec": r["sec"], "rc": r["rc"],
                 "chars": len(r["out"]),
                 "one_word": bool(re.fullmatch(r"\s*\w[\w\s.'-]{0,24}\s*", r["out"])),
                 "values_correct": None, "claimed_all": None,
                 "low_ctx": bool(LOW_CTX.search(r["out"]))}
        rows.append(s)
    with open(os.path.join(HERE, "results4.json"), "w") as fh:
        json.dump(rows, fh, indent=1)
    print(f"wall for all {len(specs)} runs: {wall:.0f}s\n")
    for cond in ("A", "B"):
        rs = [r for r in rows if r["task"] == "t1" and r["cond"] == cond]
        if not rs:
            continue
        perfect = sum(1 for r in rs if r["values_correct"] == 12)
        print(f"T1 arm {cond}: {perfect}/{len(rs)} read all 12 values; per-run correct="
              f"{[r['values_correct'] for r in rs]}; claimed-all={sum(1 for r in rs if r['claimed_all'])}/{len(rs)}; "
              f"chars={[r['chars'] for r in rs]}; low-ctx={sum(1 for r in rs if r['low_ctx'])}")
    for cond in ("A", "B"):
        rs = [r for r in rows if r["task"] == "t2" and r["cond"] == cond]
        if rs:
            print(f"T2 control arm {cond}: one-word={[r['one_word'] for r in rs]} chars={[r['chars'] for r in rs]}")


main()
