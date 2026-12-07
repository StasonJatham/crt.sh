#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
rust_dir="$PWD"
go_dir="$(cd ../crt-sh-go && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
export CRT_BENCH_ROWS="${CRT_BENCH_ROWS:-100000}"
export CRT_BENCH_ROUNDS="${CRT_BENCH_ROUNDS:-20}"
export CRT_BENCH_FIXTURE="$scratch/certificates.json"
python3 - "$scratch" "$go_dir" <<'PY'
import json
import os
import pathlib
import sys

scratch, go_dir = map(pathlib.Path, sys.argv[1:])
rows = int(os.environ["CRT_BENCH_ROWS"])
assert rows >= 1000, "CRT_BENCH_ROWS must be at least 1000"
with (scratch / "certificates.json").open("w") as fixture:
    json.dump([
        {
            "issuer_ca_id": 16418,
            "issuer_name": "C=US, O=Example Certificate Authority",
            "common_name": f"host-{i % 1000}.example.com",
            "name_value": f"host-{i % 1000}.example.com\n*.host-{i % 1000}.example.com",
            "id": i,
            "entry_timestamp": "2026-01-01T10:00:00",
        }
        for i in range(rows)
    ], fixture, separators=(",", ":"))
(scratch / "overlay.json").write_text(json.dumps({
    "Replace": {str(go_dir / "port_benchmark_test.go"): str(scratch / "bench_test.go")}
}))
PY
cat > "$scratch/bench_test.go" <<'GO'
package main

import (
	"net/http"
	"os"
	"testing"
)

type fixtureTransport string

func (data fixtureTransport) RoundTrip(*http.Request) (*http.Response, error) {
	file, err := os.Open(string(data))
	if err != nil { return nil, err }
	return &http.Response{StatusCode: 200, Body: file}, nil
}

func BenchmarkCrtNames(b *testing.B) {
	httpClient = &http.Client{Transport: fixtureTransport(os.Getenv("CRT_BENCH_FIXTURE"))}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		names, err := fetchCrtsh("example.com")
		if err != nil { b.Fatal(err) }
		if len(filterSource(names, "example.com")) != 1000 { b.Fatal("unexpected hostname count") }
	}
}
GO
(cd "$go_dir" && go test -vet=off -overlay "$scratch/overlay.json" -c -o "$scratch/go.test")
cd "$rust_dir"
rust_test="$(cargo test --release --locked --no-run --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    artifact = json.loads(line)
    if artifact.get("reason") == "compiler-artifact" and artifact.get("executable"):
        print(artifact["executable"])
')"
if [[ "$(uname -s)" == Darwin ]]; then
    time_peak() { /usr/bin/time -l "$@" 2> "$scratch/time" || { cat "$scratch/time" >&2; return 1; }; awk '/ real .* user .* sys/ {print} /page faults|block input operations/ {print} /maximum resident set size/ {printf "Peak RSS: %.2f MiB\n", $1 / 1048576}' "$scratch/time"; }
else
    time_peak() { /usr/bin/time -f 'Peak RSS: %M KiB' "$@"; }
fi
if [[ "${CRT_BENCH_PROFILE:-0}" == 1 ]]; then
    CRT_BENCH_ROUNDS=250 "$rust_test" benchmark_crt_names --ignored --nocapture &
    profile_pid=$!
    sample "$profile_pid" 3 1 -file "${CRT_BENCH_PROFILE_FILE:-/tmp/crt-sh-profile.txt}"
    wait "$profile_pid"
    exit
fi
for run in 1 2 3; do
    time_peak "$scratch/go.test" -test.run '^$' -test.bench '^BenchmarkCrtNames$' -test.benchtime="${CRT_BENCH_ROUNDS}x"
    time_peak "$rust_test" benchmark_crt_names --ignored --nocapture
done
