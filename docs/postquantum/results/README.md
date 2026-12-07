# Captured results

Output of runs on the development machine (Apple M4 Max, dev builds unless
noted). Counts vary from run to run. One local file path in
`demo-slashing.txt` is replaced by `<work dir>`; nothing else is edited.

| File | Captured | What it is |
|---|---|---|
| `ax-benchmark.txt` | 5 December 2026 | `cargo run --release -p agave-ax-sig --example bench`: sizes and timings next to the paper's figures |
| `demo-output.txt` | 5 December 2026 | `pq-wallet/demo.sh` on TowerBFT, before node identities became Falcon keys. That mode no longer works; kept as the record of the first milestone |
| `demo-output-alpenglow.txt` | 7 December 2026 | `pq-wallet/demo.sh ... --alpenglow` |
| `demo-key-registry.txt` | 7 December 2026 | `pq-wallet/demo-key-root.sh` |
| `demo-slashing.txt` | 7 December 2026 | `pq-wallet/demo-slashing.sh` |
| `ax-cluster-tests.txt` | 5 to 7 December 2026 | Summaries of the cluster test runs after each stage, oldest first |
| `bandwidth-vs-paper.txt` | 7 December 2026 | `test_alpenglow_vote_bandwidth`: vote transport bytes per peer and slot next to white paper 6.4 |

All except `bandwidth-vs-paper.txt` were captured before the additions of
7 December (restart safety, repair on commitments, validators after genesis,
vote credits).
