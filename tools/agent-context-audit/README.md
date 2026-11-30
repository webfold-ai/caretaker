# agent-context-audit

An instrument for measuring agent output-length steering. Every number in that document is
counted from the transcripts on this host by one of these scripts, and each script prints the
denominator it used.

- `pressure.py` — the pressure narratives in the agents' reasoning, classified (context /
  runway / disk / wrap-up), by day, and the cost of a wrap-up decision (the owner's next
  message) against a control.
- `chain.py` — what happens around a compaction: how much of the session survives, what the
  agent does next, and whether the owner has to prod it.
- `compaction-effect.py` — the size of the history a compaction replaces, and the
  claim-without-measurement rate before and after.
- `ab3.py` — the A/B of the steering fix (needs `pi` on PATH and the model credentials; it
  writes to its own directory).

Run them from this directory; they read `~/.pi/agent/sessions` read-only and write only beside
themselves.
