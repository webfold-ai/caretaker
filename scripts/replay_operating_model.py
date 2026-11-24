#!/usr/bin/env python3
"""Replay the operating model against the arms that ran in this workspace.

The question this answers: does the operating model (`docs/throw-apeiron-at-it.md`) catch the
defects the incumbent procedure (`ml-architecture-standard.md` before caretaker#38) does not?

The flags are **computed** from each arm's declaration -- its question, the shape of the answer,
the instrument it used, and the controls it ran. The outcomes are **recorded**, not computed:
they are what the arms' own claims tables say after review. Nothing here is scored by hand.

Usage: replay_operating_model.py ARMS_JSON
"""
import json
import pathlib
import sys

# The shapes the operating model knows, and the instrument each one licenses.
SHAPE_TOOL = {
    "ranking": "fold",
    "bound": "cell",
    "count": "count",
    "label": "fold",
    "molecule": "generative",
    "parity": "port",
    "storage": "store",
    "audit": "audit",
}

# The checks the operating model makes. Each returns the reasons it fails.
def model_checks(arm):
    fails = []
    shape = arm.get("shape", "")
    instrument = arm.get("instrument", "")
    tool = SHAPE_TOOL.get(shape)
    if tool is None:
        fails.append(f"the shape {shape!r} is not one the model covers")
    elif tool != instrument:
        fails.append(
            f"the shape {shape!r} licenses the {tool} instrument, and the arm used {instrument!r}"
        )
    if instrument == "fold":
        if arm.get("diagnostic_object") != arm.get("question_object"):
            fails.append(
                "the diagnostic is of the design, and the question is about "
                f"{arm.get('question_object')!r}"
            )
    if not arm.get("shuffled_control"):
        fails.append("no shuffled negative control")
    if not arm.get("floor") or arm.get("floor_same_family") is not True:
        fails.append("no floor, or a floor from another family")
    if not arm.get("licence"):
        fails.append("the aggregation carries no cited law and is not declared unlicensed")
    if arm.get("labels") == "source-conflated":
        fails.append(
            "the labels scored against are a conflation: the source cannot say absent"
        )
    return fails


# The checks the incumbent procedure makes. It is a compliance procedure: it says what a
# compliant arm looks like, and every arm here complied, so it says nothing about any of them.
def incumbent_checks(arm):
    fails = []
    if arm.get("instrument") != "fold":
        fails.append("the read is not a ridge solve")
    if not arm.get("cone_reported"):
        fails.append("the cone fraction diagnostic is missing")
    if arm.get("floor") != "reservoir":
        fails.append("the floor is not the reservoir baseline")
    return fails


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    path = pathlib.Path(sys.argv[1])
    data = json.loads(path.read_text())
    arms = data["arms"]

    width = max(len(arm["name"]) for arm in arms)
    print(f"{'arm'.ljust(width)}  {'model':>6}  {'incumbent':>10}  outcome")
    print("-" * (width + 34))
    flagged = {"model": 0, "incumbent": 0}
    died = {"model": 0, "incumbent": 0}
    total_died = 0
    for arm in arms:
        model = model_checks(arm)
        incumbent = incumbent_checks(arm)
        outcome = arm["outcome"]
        if outcome != "survived":
            total_died += 1
            if model:
                flagged["model"] += 1
            if incumbent:
                flagged["incumbent"] += 1
        print(
            f"{arm['name'].ljust(width)}  "
            f"{('FLAG' if model else 'pass'):>6}  "
            f"{('FLAG' if incumbent else 'pass'):>10}  {outcome}"
        )
        for reason in model:
            print(f"{''.ljust(width)}      - {reason}")
        for reason in incumbent:
            print(f"{''.ljust(width)}      - incumbent: {reason}")

    print()
    sound = len(arms) - total_died
    print(f"arms replayed: {len(arms)}")
    print(f"arms whose headline claim died: {total_died}")
    print(f"arms whose claim stood: {sound}")
    print()
    for who in ("model", "incumbent"):
        caught = flagged[who]
        blocked = sum(
            1
            for arm in arms
            if arm["outcome"] == "survived" and (model_checks(arm) if who == "model" else incumbent_checks(arm))
        )
        print(
            f"{who:>10}: caught {caught} of {total_died} defective arms, "
            f"and would have blocked {blocked} of {sound} sound ones"
        )
    print()
    print("The flags are computed from the declarations; the outcomes are what the arms' own")
    print("claims tables say after review. A flag is a claim about the arm's setup, not about the")
    print("workload's biology.")


if __name__ == "__main__":
    main()
