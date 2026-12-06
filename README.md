# crt.sh

A fast Rust CLI for discovering hostnames in public Certificate Transparency
logs. Query five providers in parallel, export a deduplicated JSON inventory,
and compare saved inventories offline. No API key is required.

![Live crt.sh terminal run showing all five providers](cli-all-sources.png)

The live capture shows all five providers. The terminal summarizes unavailable
providers in amber. JSON keeps the full diagnostic.

## Benchmark versus the original Go crt.sh

Apple M4, median of three fresh processes with 20 iterations each. Both
versions process a file of 100,000 synthetic certificate rows containing
1,000 unique hostnames. The network is excluded.

| Metric | Original Go | Rust | Improvement |
| --- | ---: | ---: | ---: |
| Response processing per operation | 67.10 ms | 33.70 ms | **2.0× faster** |
| Peak resident memory | 102.55 MiB | 6.06 MiB | **16.9× lower** |

The Rust decoder reads certificate rows incrementally and retains unique
names. Live lookup duration depends on provider response times. To reproduce,
place the original Go checkout at commit `a087c61` in the sibling
`crt-sh-go` directory and run `./benchmark.sh` with Go, Cargo, and Python 3.

## Quickstart

Install Rust and Cargo from [rustup](https://rustup.rs/) first. The installers
build the locked release from GitHub source. The commands below use the
main branch. Rerun the same command to update the existing installation.
Set `ref` to a tag or commit SHA to pin both downloads.

**macOS and Linux (Bash or Zsh)**

```sh
repo=StasonJatham/crt.sh; ref=main; installer=$(curl -fsSL "https://raw.githubusercontent.com/$repo/$ref/scripts/install.sh") && sh -c "$installer" install-crt-sh "$repo" "$ref" && crt_bin=$(cd "${CRT_SH_INSTALL_DIR:-$HOME/.local/bin}" && pwd -P) && { case ":$PATH:" in *":$crt_bin:"*) ;; *) export PATH="$crt_bin${PATH:+:$PATH}" ;; esac; hash -r; }
```

Run `crt.sh -d example.com`. The installer also configures your login
shell so future terminals find the command.

**Windows PowerShell**

```powershell
$repo='StasonJatham/crt.sh'; $ref='main'; & ([scriptblock]::Create((irm "https://raw.githubusercontent.com/$repo/$ref/scripts/install.ps1" -ErrorAction Stop))) -Repository $repo -Ref $ref
```

Run `crt.sh -d example.com` in PowerShell, or `crt.sh.exe -d example.com`
in Command Prompt. The installer updates your user PATH and adds the
`crt.sh` alias to your PowerShell profile.

Set `CRT_SH_INSTALL_DIR` before installing to use a different directory.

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

Use `-t` to set the per-request timeout in seconds and `-s` to skip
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
nonzero if every selected provider fails. In the latest investigation,
Sectigo requests timed out even through curl. Shodan CTL returned a cached
HTTP 200 with a zero-byte body for `example.com`. The client reports that
explicitly and accepts a valid empty JSON array as a successful empty
result. It also distinguishes Sectigo HTML responses from certificate JSON.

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
