#!/usr/bin/env bash
# Rough load check: fire N submissions at a fresh log from one curl process running C requests
# in parallel, then confirm every submission got a receipt, the indices have no gaps, and five
# sampled receipts verify. This is a sanity check on one machine, not a benchmark.
#
# Needs: .NET 10 SDK, curl 7.66+, jq, sqlite3, perl. Set DOTNET=/path/to/dotnet if dotnet on PATH is not 10.
set -euo pipefail

cd "$(dirname "$0")/.."
DOTNET=${DOTNET:-dotnet}
PORT=${PORT:-5091}
N=${N:-2000}
C=${C:-32}
LOG=http://127.0.0.1:$PORT
OUT=demo-out/load
DB=$OUT/deedlog.db

http_curl() { curl --max-time 5 "$@"; }

"$DOTNET" build -c Release -v quiet -nologo >/dev/null
rm -rf "$OUT"
mkdir -p "$OUT/receipts"

if http_curl -s -o /dev/null "$LOG/sth" 2>/dev/null; then
  echo "something already answers on $LOG, stop it or set PORT" >&2
  exit 2
fi
DeedLog__DatabasePath=$DB DeedLog__KeyPath=$OUT/log.key ASPNETCORE_URLS=$LOG Logging__LogLevel__Default=Warning \
  "$DOTNET" src/DeedLog.Api/bin/Release/net10.0/DeedLog.Api.dll >"$OUT/api.log" 2>&1 &
api_pid=$!
trap 'kill $api_pid 2>/dev/null || true' EXIT
up=0
for _ in $(seq 1 50); do
  kill -0 "$api_pid" 2>/dev/null || break
  size=$(http_curl -sf "$LOG/sth" 2>/dev/null | jq -e .treeSize) && { up=1; break; }
  sleep 0.2
done
if [[ $up -ne 1 ]]; then
  echo "api did not come up, see $OUT/api.log" >&2
  exit 2
fi
if [[ $size -ne 0 ]]; then
  echo "the log on $LOG has tree size $size, expected a fresh one" >&2
  exit 2
fi
http_curl -sf "$LOG/public-key" >"$OUT/log.pub"

# One curl config with N requests, so the timing is not swamped by starting N processes.
for i in $(seq 0 $((N - 1))); do
  hash=$(printf '%064x' "$i")
  [[ $i -gt 0 ]] && echo next
  printf 'url = "%s/entries"\nfail\nmax-time = 10\nheader = "content-type: application/json"\ndata = "{\\"documentHash\\":\\"%s\\",\\"metadata\\":{\\"n\\":\\"%s\\"}}"\noutput = "%s/receipts/%s.json"\n' \
    "$LOG" "$hash" "$i" "$OUT" "$i"
done >"$OUT/requests.curl"

# perl rather than date +%s.%N, which BSD date on macOS does not support.
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
start=$(now)
curl -sf --parallel --parallel-max "$C" -K "$OUT/requests.curl" || true
end=$(now)

elapsed=$(awk -v s="$start" -v e="$end" 'BEGIN { print e - s }')
jq -c '{i: .leafIndex, size: .treeHead.treeSize}' "$OUT"/receipts/*.json >"$OUT/results.jsonl"

echo "submissions:         $N, $C in flight at a time"
printf 'wall time:           %.2f s\n' "$elapsed"
printf 'throughput:          %.0f submissions/s\n' "$(awk -v n="$N" -v t="$elapsed" 'BEGIN { print n / t }')"
returned=$(wc -l <"$OUT/results.jsonl" | tr -d ' ')
indices=$(jq -r .i "$OUT/results.jsonl" | sort -n | uniq | wc -l | tr -d ' ')
echo "receipts returned:   $returned"
echo "distinct indices:    $indices"
echo "distinct tree heads: $(jq -r .size "$OUT/results.jsonl" | sort -n | uniq | wc -l) (one per writer batch)"
echo "leaves table:        $(sqlite3 "$DB" 'SELECT COUNT(*) || " rows, index " || MIN(leaf_index) || ".." || MAX(leaf_index) FROM leaves')"
echo "final tree size:     $(http_curl -sf "$LOG/sth" | jq .treeSize)"
echo "inclusion proof for leaf 0:  $(http_curl -sf "$LOG/proof/inclusion?index=0" | jq '.proof | length') hashes"
echo "consistency proof 1 -> $N: $(http_curl -sf "$LOG/proof/consistency?from=1" | jq '.proof | length') hashes"

failed=0
for i in 0 1 $((N / 3)) $((N / 2)) $((N - 1)); do
  "$DOTNET" src/DeedLog.Cli/bin/Release/net10.0/deedlog.dll verify "$OUT/receipts/$i.json" --key "$OUT/log.pub" >/dev/null \
    || failed=$((failed + 1))
done
echo "sampled receipts (5) failing verification: $failed"

if [[ $failed -ne 0 || $returned -ne $N || $indices -ne $N ]]; then
  echo "load check failed" >&2
  exit 1
fi
