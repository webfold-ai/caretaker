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
