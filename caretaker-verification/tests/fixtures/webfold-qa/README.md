Real output of `webfold-qa visual run` (webfold-ai/webfold-qa PR #1, branch
claude/busy-heisenberg-4ou6f8, debug build at de10d40), produced on 2026-10-09
by: a first run with `on_missing_baseline = "accept"` on branch `main`, then
a change to `site/a.html` and a second run with `on_missing_baseline = "fail"`
on branch `feat/x` (exit code 1). Only the sandbox path in each item's `url`
was rewritten to `file:///work`. `manifest.json` is unmodified.
