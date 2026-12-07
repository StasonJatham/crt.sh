# crt.sh

A fast Rust CLI for discovering hostnames in public Certificate Transparency
logs. Query five providers in parallel, export a deduplicated JSON inventory,
and compare saved inventories offline. No API key is required.

![Live crt.sh terminal run showing all five providers](cli-all-sources.png)

The live capture shows all five providers. The terminal summarizes unavailable
providers in amber. JSON keeps the full diagnostic.

## Benchmark versus the original Go crt.sh

Median of three release runs on Apple M4. Both versions processed the same
100,000 certificate rows and returned 1,000 unique hostnames.

| Metric | Original Go | Rust | Improvement |
| --- | ---: | ---: | ---: |
| Response processing per operation | 70.17 ms | 28.00 ms | **2.5× faster** |
| Peak resident memory | 102.69 MiB | 6.08 MiB | **16.9× lower** |

See [PERFORMANCE.md](PERFORMANCE.md) for before-and-after results and
reproduction instructions. Live lookup time depends on provider response times.

## Quickstart

Install Rust and Cargo with [rustup](https://rustup.rs/). Rerun the same
installer to update an existing installation.

**macOS and Linux**

```sh
installer=$(curl -fsSL https://raw.githubusercontent.com/StasonJatham/crt.sh/main/scripts/install.sh) &&
  sh -c "$installer" &&
  crt_bin=$(cd "${CRT_SH_INSTALL_DIR:-$HOME/.local/bin}" && pwd -P) &&
  case ":${PATH:-}:" in
    *":$crt_bin:"*) ;;
    *) export PATH="$crt_bin${PATH:+:$PATH}" ;;
  esac
```

Run `crt.sh -d example.com` in the same Bash or Zsh terminal. The
installer also configures PATH for future terminals.

**Windows PowerShell**

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/StasonJatham/crt.sh/main/scripts/install.ps1 -ErrorAction Stop)))
```

Run `crt.sh -d example.com` in PowerShell, or `crt.sh.exe -d example.com`
in a new Command Prompt. The installer configures the user PATH and
PowerShell alias.

Use `CRT_SH_INSTALL_DIR` to change the destination. To try the installer from
a local checkout on macOS or Linux, run `CRT_SH_SOURCE_DIR="$PWD" sh scripts/install.sh`.

## Build and run

On macOS or Linux, install Rust and Cargo, then run:

```sh
make
target/release/crt.sh -d example.com
```

| Task | Command after building |
| --- | --- |
| Query several domains | `target/release/crt.sh -d example.com,example.org` |
| Read a domain list | `target/release/crt.sh -l domains.txt` |
| Pipe hostnames | `crt.sh -d example.com --pipe \| sort -u` |
| Query by organization through Sectigo | `target/release/crt.sh -O "Example Organization"` |
| Export JSON with provider contributions | `target/release/crt.sh -d example.com -f json -o today.json --provider-report` |
| Export Burp scope | `target/release/crt.sh -d example.com -f burp -o scope.json` |
| Compare saved inventories | `target/release/crt.sh --diff yesterday.json today.json > changes.json` |

Use `-t` to set the per-request timeout in seconds. Shodan CTL waits at most
20 seconds and honors any shorter `-t` value. Use `-s` to skip
comma-separated provider names. Text goes to stdout by default. JSON and
Burp scope default to `<domain>_ct.json` and `<domain>_burp_scope.json`.
Set `NO_COLOR=1` for plain terminal output. Agents can use the
[crt.sh skill](skills/crt-sh/SKILL.md).

## Pipe mode

`--pipe` streams one deduplicated hostname per line for each target as
providers finish. Stdout carries only hostnames. Provider errors go to
stderr. The CLI exits cleanly if the receiving command closes the pipe.

```sh
crt.sh -d example.com --pipe | dnsx -silent
crt.sh -l domains.txt --pipe | sort -u > hostnames.txt
```

[ProjectDiscovery dnsx](https://github.com/projectdiscovery/dnsx#dns-resolving)
reads hostnames from stdin. Use `sort -u` when you need deduplication
across a whole domain list.

## JSON inventories and changes

Per-provider statistics include name count, duration, and any error.
`--provider-report` adds `unique_count` for names seen by exactly one
successful provider. In text and Burp modes, the report goes to stderr.

The offline diff accepts single-target and multi-target JSON from either the
Rust or Go version. It reports hostname additions and removals for shared
targets and lists targets present in only one file separately. Changes are
unconfirmed when the provider sets differ. A failed provider in the earlier
snapshot makes additions unconfirmed, and a failure in the later snapshot
makes removals unconfirmed.

## Provider availability

The CLI keeps results from providers that answered successfully and exits
nonzero if every selected provider fails. Shodan CTL can time out or return
HTTP 200 with an empty body. Both are provider errors. A valid JSON array
such as `[]` can still represent a successful empty result. Pass
`-s shodan-ctl` to skip this source entirely. The CLI also distinguishes
Sectigo HTML responses from certificate JSON.

crt.live documents a limit of 10 text lookups per minute per IP. Its
historical coverage is still being backfilled. Use `-s crt.live` for batches
that would exceed the published rate.

The CLI rejects individual crt.sh rows over 8 MiB, hostname lines over
4 KiB, and buffered JSON responses over 16 MiB. Streaming providers can
return many rows. Memory also depends on the number of unique names kept.

## Sources and acknowledgments

Thanks to the teams that publish and operate these CT indexes, and to
[az7rb and the upstream contributors](https://github.com/az7rb/crt.sh) for
the Go CLI that inspired this Rust implementation. See the [MIT license](LICENSE).

| CLI source | Thanks to |
| --- | --- |
| `crt.sh` | [Sectigo’s crt.sh team](https://crt.sh/) |
| `certspotter` | [SSLMate’s Cert Spotter team](https://sslmate.com/certspotter/api/) |
| `crt.name` | [The crt.name maintainers](https://crt.name/) |
| `shodan-ctl` | [Shodan’s Certificate Transparency Log team](https://book.shodan.io/developer-apis/certificate-transparency/) |
| `crt.live` | [The crt.live maintainers](https://crt.live/about) |
