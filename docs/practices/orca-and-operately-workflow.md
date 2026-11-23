# Practice: Orca worktrees, the peregrine harness, and the Operately record

Written 2026-11-24, from a session that used all three. Companion:
[`github-repo-visibility-and-content-moves.md`](github-repo-visibility-and-content-moves.md) holds
the GitHub- and git-side lessons.

## 1. The harness refuses to work until the task is bound

The `peregrine-governance` hook refuses **mutating** tool calls until the session is bound to an
Operately task. The refusal message names the way out:

```
peregrine harness: this session is not bound to an Operately task.
Call bind_task with the task id from your brief (or claim a ready task in your space via
operately_call list_tasks), then retry.
```

What this looks like in practice, because it is not obvious which commands are "mutating":

| command | before `bind_task` |
|---|---|
| `ls`, `cat`, `echo`, `head`, `grep` | allowed |
| `orca-ide status --json`, `orca-ide skills get …` | allowed (read-only) |
| `orca-ide repo list --json` | **refused** |
| `git -C <dir> remote -v` | **refused** |
| `command -v gh curl jq` | **refused** (it can be a mutating binary) |

So the first call in a session should be: create or find the Operately task, `bind_task`, and only
then touch the world. Writing the plan into the task description first is not bureaucracy — it is
the definition of done you will be held to.

### The record the harness expects

Per `~/projects/AGENTS.md`, every line of work carries: **branch + head sha + PR + worktree path**,
recorded on the Operately task, and the worktree removed once the PR is pushed and clean. Put it in
a comment on the task:

```
DONE — index: branch yokoszn/<slug> | head <sha> | PR <url> | MERGED as <sha> | worktree <path> (removed after push).
```

### `operately` API shapes that bite

* `create_comment` needs `parent_type: "space_task"` — `"task"` returns `Invalid params`.
* The rich-text `content` is JSON-in-a-string; the tool double-wraps it, so read the comment back
  if the formatting matters.
* `operately_record_work` with `what: "tasks"` and a `tasks[]` array creates the task; with only a
  `name`/`description` it returns "nothing to do".
* Task ids look like `slug-slug-AbCdEf…`; `bind_task` takes that id verbatim.

## 2. Orca CLI

**Resolve the executable once.** On Linux outside an Orca-managed terminal, bare `orca` is the
**GNOME screen reader** and will start speech on the user's machine. Use `orca-ide`.

```sh
orca-ide status --json          # app running, runtime state, version
orca-ide skills get orca-cli    # the version-matched guide (the SKILL.md file is a stub)
orca-ide worktree ps --json
orca-ide terminal list --json
orca-ide repo list --json
```

The binary is the source of truth for its own command surface: read `skills get` before guessing
flags, and do not fall through to a different executable if one fails.

### The registry goes stale — re-add the repo by path

`orca-ide worktree create --repo path:<clone>` failed with `repo_not_found` because the registry
still pointed at a path that no longer existed (the clone had moved). The fix is one command:

```sh
orca-ide repo add --path /abs/path/to/clone --json
orca-ide worktree create --repo path:/abs/path/to/clone --name <slug> \
  --base-branch origin/<base> --no-parent --json
```

**Check the registry's path against the filesystem before assuming Orca is broken.** `repo list`
gives `path` per repo; compare with `ls`.

### The worktree lifecycle

```sh
orca-ide worktree create --repo path:<clone> --name <slug> --base-branch origin/<base> --no-parent --json
orca-ide worktree rm --worktree id:<repoId>::<absolute-path> --force --json
```

The id is `<repoId>::<worktreePath>` — the **whole** value from `create`/`list`. A bare repo id is
not a worktree id. Remove the worktree when the PR is pushed and clean; leave no scratch
checkouts behind.

## 3. Git in a worktree, without the footguns

* **Never commit under an identity you inferred.** Read `git config user.name` /
  `git config user.email` in the worktree first. On this box the agent identity is
  `Claude Sonnet 5.5 <noreply@anthropic.com>`; the owner's is `Clay <clay@twn.systems>`. A
  README's "creator" line is not an authorisation to sign as someone.
* **Do not commit someone else's dirty work.** The root workspace `~/projects` had uncommitted
  modifications (including `AGENTS.md`) on a local branch with no upstream. Committing there would
  have swallowed another session's edits into my commit — so that file was left alone and the
  lessons went to a repo with a real branch instead.
* **Commit messages carry the Operately task id.** It is the only link between the diff and the
  record.
* **No force-push** (the repo floors say so). Rewriting an unpushed local branch with
  `git reset --hard <base>` is fine and is the clean way to redo a bad sequence.
* **Run the gate, don't wait for it.** Build/test/clippy only; never run a server or watcher
  through a build slot.

## 4. Reading the world when a page blocks you

`curl` of a Cloudflare-protected page returns **403 with a "Just a moment…" interstitial** (that is
what Perplexity does). The reader proxy gets the rendered text:

```sh
curl -s -m 60 "https://r.jina.ai/https://<target-url>" -o out.txt
```

For a Perplexity *shared session*, `www.perplexity.ai/search/<id>` redirects to
`/session/<id>`; the reader returns the whole conversation including the sources and the
follow-up prompts. For GitHub documentation, prefer the **raw markdown in `github/docs`** over the
rendered site — it is authoritative and diffable:

```sh
gh api "/repos/github/docs/git/trees/main?recursive=1" --jq '.tree[].path' | grep <topic>
curl -s "https://raw.githubusercontent.com/github/docs/main/content/<path>.md"
```

## 5. Research method that survived contact

* **Quote the source, not your memory.** Every claim in a document carries the command or the URL
  that produced it; where a claim is the owner's and unverified here, it is labelled
  `OWNER-SUPPLIED / UNVERIFIED` rather than smoothed into a fact.
* **Sample the population.** "The in-repo social preview works" was a community belief; sampling
  four repos that use the file (2 worked, 2 did not) and then testing it on our own merged repo
  turned belief into a finding — and into a different instruction (use the Settings upload).
* **Record the negative result.** The valuable output was often what did **not** work: the topic
  set that was replaced rather than merged, the README example that was rejected by the binary,
  the fork that could not be found by search.
* **Do not invent a citation.** When the mechanism is undocumented (GitHub Trending's weighting),
  say that it is undocumented and give the observation that replaced the assumption.

## 6. The pattern that decides when to act and when to wait

On 2026-11-24 the owner said, in effect: *"this was a mock-up … we would migrate the repos to
webfold (don't do that, let me later after we think about this a bit more)"*. The correct handling
of that sentence is:

1. **Do not perform the deferred action.** Nothing moved, renamed or archived for it.
2. **Record the intent with its condition** — "if TWN chooses to do an Australian AI lab" — so the
   record carries the precondition, not just the wish.
3. **Take a read-only inventory** so the later decision starts from facts, not from memory.
4. **Write the definition of done for the later decision**, so the next agent knows what a decision
   looks like when it is taken.
5. **Say plainly in the reply that nothing was moved.** Silence on a deferred action reads as
   "probably done".
