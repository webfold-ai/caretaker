# Practice: GitHub repository visibility, metadata and moving content between repos

Written 2026-11-24, after the GitHub-visibility and repo-consolidation pass over the
`webfold-ai` and `Ptyktos` public portfolios. Everything here was measured, not assumed; each
claim carries the command that produced it. Companion: the positioning side of that pass is in
`webfold-ai/web-agents-marketing` (`docs/GITHUB-VISIBILITY-PLAYBOOK-2026-11.md`), and the harness
side is in [`orca-and-operately-workflow.md`](orca-and-operately-workflow.md).

## Why this document exists

The public surface of a repository is not the code. It is: the **description**, the **topics**, the
**README's first screen**, the **social-preview card**, the **topics/fork status**, and the **CI
badge**. On 2026-11-24 an audit of all 28 public repos in `webfold-ai` + `Ptyktos` found:

- 20 of 28 had **zero topics** — they were invisible to topic search.
- 7 of 28 had **no description**.
- 0 of 28 had a **custom social-preview card**.
- **10 of 28 were forks** — forks are excluded from default search and never trend, so metadata on
  a fork buys nothing.
- 2 public repos had **red CI on their default branch**.

None of that is visible from inside the repo. It is visible from the API, and it is the difference
between a project that can be found and one that cannot.

---

## 1. GitHub API traps (each one cost a round trip)

| trap | what actually happens | what to do |
|---|---|---|
| `PATCH /repos/{o}/{r}` with `topics` in the body | **silently ignored** — the response is 200 and the topics do not change | topics go through `PUT /repos/{o}/{r}/topics` with `{"names":[…]}` |
| `gh api -X PUT …/topics -f topics=a,b,c` | sends the **string** `"a,b,c"`; the call succeeds and nothing is applied | send a JSON array: `gh api -X PUT …/topics --input -` with `{"names":[…]}` |
| `PUT /repos/{o}/{r}/topics` | **replaces** the whole set — it does not merge, and owner-chosen topics disappear silently | read the live set first (`GET …/topics`), union it with the new set, cap at 20, then PUT. Prove it afterwards with a second GET |
| `POST /repos/{o}/{r}/merges` / `PUT …/merges` | **404** — there is no REST merge endpoint (it needs a git checkout) | merge with `gh pr merge <n> --repo <o>/<r> --merge` (keeps the merge commits) or `--squash` |
| `gh api "search/repositories?q=…"` | **separate, tiny rate limit** (30 requests/minute authenticated) — the core API allows 5000/hour | sleep between search calls; use core endpoints for bulk work |
| code search `filename:social-preview.png path:.github` | only **9 repositories** on all of GitHub have it | the in-repo social-preview file is a rare, unproven convention — use the Settings upload |
| `GET /repos/{o}/{r}` → `.fork`, `.parent.full_name` | the fastest way to learn that a repo is someone else's | check this **before** spending marketing effort on a repo |
| a renamed or moved repository | the REST API follows the redirect; an **anonymous HTTP GET 404s for any private repo**, current name or not | decide identity with the API, not with curl: `gh api /repos/<old> --jq .id` and `gh api /repos/<new> --jq .id` — equal ids mean one repo. Instance 2026-11-24: `Ptyktos/web-agents-marketing` and `webfold-ai/webfold-marketing` are both id 1377866846 |

### Verifying a metadata change

Never trust the write. Read it back:

```sh
gh api "/repos/{o}/{r}"            --jq '{desc:.description, topics:.topics, homepage:.homepage}'
gh api "/repos/{o}/{r}/topics"     --jq '.names'
```

and prove the *effect*, not the field — a repo with topics is only useful if search finds it:

```sh
gh api "search/repositories?q=topic:mcp+org:webfold-ai" --jq '.total_count, [.items[].full_name]'
```

### Fork status changes what marketing is possible

GitHub's search excludes forks unless the query asks for them (`forks:true` / `forks:include`),
and Trending never features them. A fork's stars are the fork's. So for a repo that is a fork,
the only real moves are: **make it canonical** (un-fork / transfer), **get write access to the
parent and fix it there**, or **stop spending on it**. On 2026-11-24, 10 of our 28 public repos
were forks of `vercel-labs/json-render`, `max-sixty/worktrunk`, `microsoft/winget-pkgs`,
`tryatlas/atlas`, `h5i-dev/h5i`, `rustonbsd/iroh-lan`, `rtk-ai/grit`, `eval-sys/ibench`,
`LukeDSchenk/biter` and `sanguinehost/apeiron` — and `sanguinehost/apeiron` (the canonical parent
of `webfold-ai/apeiron`) was **not writable** from the account in use (`permissions.push=false`).
That is a decision for the owner, not a click.

---

## 2. What the discovery surfaces actually are

| surface | what it is | can we control it? |
|---|---|---|
| **Topics** | ≤20, lowercase letters/digits/hyphens, ≤50 chars. They feed topic search, `github.com/topics/`, and Explore. GitHub also *suggests* topics for public repos from their content | **yes** — the whole surface |
| **Featured topics** | the topics with the most repositories, shown at `github.com/topics/` | only by owning one |
| **Curated topics** | topics community members gave a description and logo to, via `github/github/explore` | yes, by contributing to that repo |
| **Explore** | popular and relevant repos; one of several factors is stars | indirectly |
| **Trending** | **star velocity in a window** (`since=daily|weekly|monthly`), weighted. Fetched `/trending?since=weekly` shows 13 entries each annotated "N stars this week"; the displayed order is **not** a sort by the displayed count, so a weighted score sits on top. The weighting is **not documented** anywhere in `github/docs` | only by earning a burst of stars |
| **Collections** | 22 GitHub-curated collections at `github.com/collections`. The docs page is **retired** (404, and no `content/collections/**` in the `github/docs` tree) and the collection page has **no submit form** | no — granted, not applied for |
| **Social preview** | the card a link shows. GitHub's **generated** card is served from `opengraph.githubassets.com/<hash>/<owner>/<repo>`; a **custom** one from `repository-images.githubusercontent.com/<id>/<uuid>` | yes, but via **Settings → General → Social preview** (one upload per repo; PNG/JPG/GIF <1 MB, 1280×640) |

**The social-preview trap.** Committing `.github/social-preview.png` is a community convention that
GitHub's docs never mention. Sampled 4 repos that carry it: 2 serve a custom card, 2 still serve
the generated one. Our own merged test (`Ptyktos/sdirstat`, file on `main`, 947,923 bytes,
1280×640) **did not** flip its `og:image` after the merge + 30 minutes, checked again with a
cache-busting query. Conclusion: do not rely on it — upload through Settings.

### The rule for metadata

* **One sentence, one job.** The description names the thing and the audience; it is not a
  paragraph. The portfolio's own rule (see `web-agents-marketing/README.md`) is stricter still:
  every number quoted in a marketing doc links to a result file.
* **Never overwrite owner text.** Fill empty descriptions from the crate's own `Cargo.toml`
  `description`; leave existing ones alone even when they are long.
* **Topics = purpose + subject area + language.** No stuffing. A topic that does not exist yet is
  created by GitHub on first use, so niche terms are free.

---

## 3. Making a repository easy to try (the daily.dev playbook, condensed)

Source: [“How to get more GitHub stars for your open source project, without buying them”](https://daily.dev/blog/how-to-get-more-github-stars/),
Daniela Torres, 2026-11-22.

1. **First screen, in this order:** one-sentence pitch → badges → install → a runnable example with
   its real output → what it does **not** do → the first likely failure and its fix.
2. **Run every command you document.** A README that was never executed is a README that is wrong.
   On 2026-11-24 the arxiv-search README shipped a bare `tools/call` on stdio; the built binary
   answered `expect initialized request, but received: …` — the MCP handshake
   (`initialize` → `notifications/initialized` → `tools/call`) is mandatory. The README was
   corrected against the binary's real response before it was pushed.
3. **Say what it does not do.** Scope honesty is a trust signal, not a weakness.
4. **Document the first likely failure** with symptom → cause → fix, each claim pointing at code.
5. **Never buy, trade or automate stars.** GitHub AUP §4 forbids "rank abuse, such as automated
   starring or following" and "secondary markets for the purpose of the proliferation of
   inauthentic activity". A star is a bookmark, not proof of use: track installs, weekly actives and
   setup problems instead.
6. **Earn the distribution.** Share where the problem is discussed, obey each venue's rules,
   disclose that you maintain the project, ask for technical feedback rather than stars.

---

## 4. Repairing a red CI on a public repo (two patterns, both real)

### 4.1 A stale `Cargo.lock` breaks every `--locked` build

`cargo build --release --locked` failed on `Ptyktos/sdirstat`'s default branch with:

```
error: cannot update the lock file …/Cargo.lock because --locked was passed to prevent this
```

The lock file still carried two `[[patch.unused]]` entries (for the `sangdb` and `ruler` git
patches) that the workspace no longer referenced, so cargo wanted to rewrite it and `--locked`
forbade it.

Diagnosis, without touching the dependency graph:

```sh
cargo update --dry-run     # → "Locking 0 packages to latest compatible versions"
git diff Cargo.lock        # after any cargo command: the only delta was those 9 stale lines
cargo metadata --locked    # → exit 101 before the fix, exit 0 after
```

**The rule:** a stale `[[patch.unused]]` block is a lock file that no longer matches the
manifest. Regenerate it, and check the diff is *only* the stale entries — no version moved.

### 4.2 The lint your local toolchain cannot see

CI runs `cargo clippy --all-targets --all-features -- -D warnings` on **stable**, which was
1.100 on 2026-11-24; the workstation had 1.96. The newer clippy flagged six `map_unwrap_or` and
four `assert_is_empty` sites that 1.96 passed silently. Fixing them against the local toolchain
produced a green local run and a red CI, twice.

**The rule:** reproduce the CI toolchain locally before fixing a CI lint. On this box the match was:

```sh
rustup toolchain list                       # nightly-2026-09-17 = rustc 1.100.0-nightly
cargo +nightly-2026-09-17 clippy --all-targets --all-features -- -D warnings
```

Also remember: `#[expect(clippy::some_lint)]` on a lint that does not exist in *your* toolchain
fails under `-D warnings` locally (`unknown lint`) while passing in CI. Add `-A unknown-lints` to
the local run rather than deleting the attribute.

---

## 5. Moving content between repositories

**Method — `git subtree`, history preserved, one prefix per source:**

```sh
git subtree add --prefix=<dir> https://github.com/<owner>/<repo>.git <default-branch>
git commit --amend -m "move(<dir>): bring the source repo into <target> …"   # replace the
                                                                            # "Add 'dir/' from …" message
```

Notes that cost time:

* `git subtree add` **rewrites the source commits** with the prefix and creates a merge commit;
  amend its message straight away — the default message ("Add 'x/' from commit 'y'") says nothing.
* The source's **default branch is not always `main`** (`foundry-marketing` is on `master`).
  Check `GET /repos/{o}/{r}` → `.default_branch` before you add.
* The merge must be done **inside a worktree** (see
  [`orca-and-operately-workflow.md`](orca-and-operately-workflow.md)), not in a shared checkout.
* Do the four sources one at a time and amend each one before starting the next: `git commit
  --amend` only touches `HEAD`, so a loop of adds-then-amends leaves every commit but the last
  with the default message. (This happened; it was fixed by `git reset --hard <base>` and redoing
  the adds in sequence.)

### Proving the move — SHA level, not file count

File counts prove nothing; content hashes do. Every blob's git SHA in the merged tree must equal
the SHA the source repo's API reports:

```sh
gh api "/repos/<source>/git/trees/<branch>?recursive=1"   # → blob shas
git ls-files -s <dir>                                     # → blob shas in the merged tree
```

Compare them path-by-path. Expected result: `0 missing, 0 extra, 0 content differences`. The only
files that may differ are the ones deliberately edited in the move (e.g. cross-links rewritten to
relative paths because both repos now live together).

### Archiving the source is the reversible half of "move"

GitHub has no "move repo into repo". The reversible ending is: merge the content in, **archive** the
source (`PATCH /repos/{o}/{r}` with `{"archived": true}`), and leave a pointer — a README notice at
the top and a description that says where it went. Archiving is reversible; **deleting is not**,
and the repo's floor forbids destructive commands.

Order matters: the target's default branch must carry the content **before** the source is
archived, or the archive points at a PR branch that may never merge.

---

## 6. Checklist for a repository-visibility pass

1. `GET /repos/{o}/{r}` → fork? parent? default branch? description? topics? (one call per repo)
2. Fill empty descriptions from the manifest; never overwrite owner text.
3. Union topics with the live set (≤20) and PUT them; read back.
4. Prove discovery: a `search/repositories` query per topic that matters.
5. Check the README first screen against the five items in §3.
6. Check CI is green on the default branch — a red badge reads as abandoned.
7. Set the social preview **through Settings** (in-repo file is not reliable).
8. Record what was applied and what was found in the marketing repo, and the decisions the owner
   still owes (forks, releases, security jobs).
