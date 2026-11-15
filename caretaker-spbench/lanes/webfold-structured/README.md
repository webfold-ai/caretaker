# Webfold structured conversion lane

The Rust harnesses are maintained in `../../webfold-bench/bench/`.
This spbench entry point runs frozen offline HTML and document corpora against
Webfold, Firecrawl's `html-extractor`, and anydoc. See
`../../webfold-bench/bench/STRUCTURED-CONVERSION.md` for setup, scoring and the
separate search/document tracks. Outputs are JSON with one row per tool and
fixture. Hot samples time the two Rust conversion functions in-process. Cold
samples launch the same Rust runner binary for each tool and include file read.

`./run.sh doctor` reports the track status and checked-out revision for all seven
requested benchmark sources. The HTML and public-document lanes run today.
The search lanes need provider adapters and a fixed agent. Calamine's direct
reader lane compares upstream with a separate Apeiron-backed Calamine fork on
identical public workbooks, checking every sheet and cell before timing. The funding upstream's own public
artifact verifier currently fails on a missing snapshot, as recorded in the
benchmark report.

```bash
./run.sh --corpus /path/to/html-extractor/crates/html-extractor/tests/fixtures \
  --out /path/to/results.json --warmup 2 --samples 7 --iterations 50

./run.sh document --fixtures /path/to/anydoc/tests/fixtures \
  --out /path/to/document-results.json --warmup 2 --samples 7 --iterations 20

./run.sh calamine --fixtures /path/to/calamine/tests \
  --out /path/to/calamine-results.json --warmup 2 --samples 7 --iterations 20
```
