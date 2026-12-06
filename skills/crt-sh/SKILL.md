---
name: crt-sh
description: Use the Rust crt.sh CLI for passive Certificate Transparency hostname inventories, provider contribution reports, and offline comparisons of saved JSON inventories.
---

# crt.sh

Use public certificate observations to inventory hostnames. A listed name
does not establish that it currently resolves or that a certificate is valid.

## Run a lookup

From the repository root, build with `make` if `target/release/crt.sh`
does not exist. Use the repository binary to avoid picking up the original
Go executable from `PATH`.

```sh
target/release/crt.sh -d example.com -f json -o today.json --provider-report
target/release/crt.sh -l domains.txt -f json -o inventory.json
target/release/crt.sh --diff yesterday.json today.json > changes.json
```

Use `--pipe` for line-delimited hostnames on stdout when chaining tools. `-d` accepts comma-separated
domains. `-O` performs organization lookup through Sectigo only.

## Interpret results

- Read `sources` for provider counts, timings, and errors. A lookup can
  succeed with partial results. Treat `unique_count` as exclusive among
  the successful providers in that lookup.
- Inspect `unconfirmed_added` and `unconfirmed_removed` in diff output when
  provider errors or a changed provider set affect the comparison.
- An empty HTTP body is a provider failure. A valid empty JSON array is
  a successful empty result. If every selected provider fails, the CLI
  exits nonzero and can still write JSON diagnostics.
- The five domain providers run by default. Use `-s` with comma-separated
  provider names to isolate a failure and `-t` for a per-request timeout
  in seconds. crt.live allows 10 text requests per minute per IP, so skip
  it with `-s crt.live` if the batch would exceed that limit.

See the [README](../../README.md) for provider names and benchmark details.
