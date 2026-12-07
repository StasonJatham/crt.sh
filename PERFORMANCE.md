# crt.sh performance audit

The benchmark measures response processing without provider network
latency. It feeds identical certificate JSON to the original Go crt.sh
and the Rust parser, requires 1,000 unique hostnames, and runs each release
binary three times. Measurements were taken on an Apple M4 with Rust
1.96 and macOS. Go baseline commit is `a087c61`. Rust baseline commit is
`0ea5daa`.

## Measured results

Values are medians of the three runs. Peak RSS covers the whole benchmark
process.

| Fixture | Implementation | Mean ms/op | Peak RSS |
| --- | --- | ---: | ---: |
| 100,000 rows | Original Go | 70.17 | 102.69 MiB |
| 100,000 rows | Previous Rust | 35.26 | 6.08 MiB |
| 100,000 rows | Current Rust | 28.00 | 6.08 MiB |
| 1,000 rows | Original Go | 1.35 | 18.08 MiB |
| 1,000 rows | Current Rust | 0.38 | 6.06 MiB |

For 100,000 rows, Rust processed approximately **3.57 million rows/s**, up
from **2.84 million rows/s** before the change. Rust improved throughput
26% over its previous implementation and processed the fixture 2.5× as
fast as Go, with 16.9× lower peak RSS.

A separate 250-operation Rust run recorded **p50 28.85 ms**, **p95 30.26 ms**,
and **p99 32.73 ms**. An instrumented comparison over 20 operations recorded
9,090,185 combined calls to `malloc`, `calloc`, and `realloc` before the
change, versus 75,186 afterward. This is roughly 121× fewer calls to the
interposed libc symbols for this fixture. It is an allocation metric.
Peak process memory remained essentially unchanged versus the previous Rust
build. A separate 20-operation spot check used 0.77 s of user plus system
CPU before and 0.55 s after. Both runs reported zero block input operations
with the fixture in the OS file cache.

## Changes and trade-offs

- Borrow certificate hostname strings from the parsed JSON. The common
  path handles literal text and escaped newlines without allocating a new
  decoded string for each row. Other JSON escape sequences continue through
  the standard decoder. Shape validation, row size limits, domain checks,
  deduplication, and wildcard handling are preserved.
- Reject repeated Cert Spotter pagination cursors, including cycles that
  revisit a nonconsecutive page.
- Replace the unmaintained `chrono` dependency with `time`, preserving
  second-resolution UTC RFC 3339 inventory timestamps.
  [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
- A smaller partial-row buffering window regressed to 38.51 ms/op and was
  reverted. The portable release remains the default.

| Experimental build or setting | 100,000 rows, mean ms/op |
| --- | ---: |
| Portable release, 60 operations | 27.95 |
| Native CPU and one codegen unit for the application crate | 28.59 |
| Thin LTO and one codegen unit | 27.45 |
| Profile-guided application crate, trained on the same fixture | 24.89 |
| System allocator with `MallocNanoZone=0` | 27.97 |

PGO improved the training workload by about 11%. Its effect on other
provider and platform workloads is unverified, so the standard build does
not require a training profile. Thin LTO increased compilation work for a
small change in this trial.

macOS sampling identified JSON row decoding and hostname insertion as
remaining parser costs. Live request latency and provider availability
remain outside this parser benchmark. No allocator replacement or
architecture-specific production code is required.

## Reproduce

Place the original Go checkout at commit `a087c61` in the sibling
`crt-sh-go` directory. Run from this repository with Go, Cargo, Bash,
and Python 3 installed.

```sh
./benchmark.sh
CRT_BENCH_ROWS=1000 ./benchmark.sh
CRT_BENCH_PROFILE=1 CRT_BENCH_PROFILE_FILE=/tmp/crt-sh-profile.txt ./benchmark.sh
```

The profiling command uses macOS `sample` and runs 250 operations.
Set `CRT_BENCH_ROUNDS` to change the number of operations per run.
To compare the previous Rust parser, run the benchmark from the baseline
checkout with the same Go checkout and machine settings.

## Verification

The macOS installer was run twice against a local checkout in an isolated
home directory. It installed a working binary and added a single PATH entry.
The installed CLI returned 3,089 names for a live `example.com` lookup.
A subsequent JSON run returned the same hostname total and retained the
Shodan CTL timeout as a per-provider diagnostic. The PowerShell script
passed syntax validation on macOS. Windows execution remains unverified.
Formatting, strict Clippy, 10 unit tests, the release build, and the final
RustSec audit passed.
