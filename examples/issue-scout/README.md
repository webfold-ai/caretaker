# Reviewed public contribution catalog

These five **source-only** entries record the observed stable repository IDs, public visibility, enabled issue tracker and actual newcomer label from each repository's GitHub REST metadata and labels on 2026-12-28 12:22:50 UTC. They are not a current issue scan, public publication, or a recurring job.

| Repository | Stable ID | Ordinary contribution label |
| --- | ---: | --- |
| [superdocuments](https://github.com/webfold-ai/superdocuments) | 1389069905 | good first issue |
| [wirefold](https://github.com/webfold-ai/wirefold) | 1449915847 | good first issue |
| [glossa](https://github.com/webfold-ai/glossa) | 1370645759 | good first issue |
| [caretaker](https://github.com/webfold-ai/caretaker) | 1385411989 | good first issue |
| [statfold](https://github.com/webfold-ai/statfold) | 1461268315 | good first issue |

The exact evidence source for each is `https://api.github.com/repos/webfold-ai/<name>` and `https://api.github.com/repos/webfold-ai/<name>/labels?per_page=100`. No issue content was collected for this roster review; a separate bounded ordinary newcomer query on Superdocuments returned zero rows through the authorized connector, while the native anonymous read was unavailable. The other four repositories have no issue availability result.

The local command accepts exactly one reviewed file: `caretakerctl issue-scout --catalog <entry.json> --snapshot`. Explicit review/current policy timestamps are required; these examples expire 15 minutes after observation. Do not rewrite timestamps solely to pass the gate. An authorized refresh must actually re-verify public identity and the ordinary label policy, then obtain the current native source report. Publish only the returned envelope after a successful qualified observation. A daily cadence is not enough to claim current availability across a day at this freshness threshold; either refresh with an authorized quota-safe frequency or render stale/unavailable. No shared public GitHub crawl or per-visitor source request.

The existing website candidate accepts one snapshot at `/data/issue-scout.json` from a trusted static publisher; a multi-repository manifest and scheduler/publisher remain separate production integration gates.

Discovery queries each reviewed ordinary label separately (GitHub's comma-separated labels parameter represents AND). It inspects first pages before continuation pages, deduplicates overlapping results by immutable issue ID, and refuses conflicting identities or observations. The combined discovery cap is ten requests; it reserves twenty for four candidates' paginated comments, timeline and final issue rechecks, and two for repository identity. A truncated label window or excess candidates remains partial; it cannot become a complete refresh. Labels containing literal commas are not expressible as a single GitHub REST label filter and are rejected in the catalog.

The anonymous refresh admission is deliberately limited to one collection per rolling hour across all repositories. With a 15-minute maximum evidence lifetime this cannot keep even one snapshot continuously fresh; it is not a production availability guarantee. With four candidates a single-page read costs up to fifteen requests before extra pages/independent policy checks, so frequency and number of repositories must be selected against a measured shared quota, not visitor traffic. For continuous freshness use a separately authorized, quota-accounted server public-source credential/collector, with real policy observation and existing expiry semantics; keep the user-facing entry free without converting it into an anonymous upstream proxy. No such credential or schedule is configured here.

Ordinary discovery labels are not beginner-readiness evidence. A positive availability result gets a newcomer estimate only if the issue carries the reviewed repository label `good first issue` (case-insensitive). A reviewed `help wanted` label may enable ordinary discovery, but neither it nor an unreviewed incidental newcomer label can establish beginner suitability. Assigned, claimed, unknown or stale evidence never earns that estimate.
