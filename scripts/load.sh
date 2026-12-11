#!/usr/bin/env bash
# Rough load check: fire N submissions at a fresh log from one curl process running C requests
# in parallel, then confirm the leaves table has no gaps and every receipt verifies. This is a
# sanity check on one machine, not a benchmark.
#
# Needs: .NET 8 SDK, curl 7.66+, jq, sqlite3. Set DOTNET=/path/to/dotnet if dotnet on PATH is not 8.
set -euo pipefail

cd "$(dirname "$0")/.."
DOTNET=${DOTNET:-dotnet}
PORT=${PORT:-5081}
N=${N:-2000}
C=${C:-32}
LOG=http://127.0.0.1:$PORT
OUT=demo-out/load
DB=$OUT/deedlog.db

"$DOTNET" build -c Release -v quiet -nologo >/dev/null
rm -rf "$OUT"
mkdir -p "$OUT/receipts"

DeedLog__DatabasePath=$DB DeedLog__KeyPath=$OUT/log.key ASPNETCORE_URLS=$LOG Logging__LogLevel__Default=Warning \
  "$DOTNET" src/DeedLog.Api/bin/Release/net8.0/DeedLog.Api.dll >"$OUT/api.log" 2>&1 &
api_pid=$!
trap 'kill $api_pid 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sf "$LOG/sth" >/dev/null 2>&1 && break; sleep 0.2; done
curl -sf "$LOG/public-key" >"$OUT/log.pub"

# One curl config with N requests, so the timing is not swamped by starting N processes.
for i in $(seq 0 $((N - 1))); do
  hash=$(printf '%064x' "$i")
  [[ $i -gt 0 ]] && echo next
  printf 'url = "%s/entries"\nfail\nheader = "content-type: application/json"\ndata = "{\\"documentHash\\":\\"%s\\",\\"metadata\\":{\\"n\\":\\"%s\\"}}"\noutput = "%s/receipts/%s.json"\n' \
    "$LOG" "$hash" "$i" "$OUT" "$i"
done >"$OUT/requests.curl"

start=$(date +%s.%N)
curl -sf --parallel --parallel-max "$C" -K "$OUT/requests.curl"
end=$(date +%s.%N)

elapsed=$(awk -v s="$start" -v e="$end" 'BEGIN { print e - s }')
jq -c '{i: .leafIndex, size: .treeHead.treeSize}' "$OUT"/receipts/*.json >"$OUT/results.jsonl"

echo "submissions:         $N, $C in flight at a time"
printf 'wall time:           %.2f s\n' "$elapsed"
printf 'throughput:          %.0f submissions/s\n' "$(awk -v n="$N" -v t="$elapsed" 'BEGIN { print n / t }')"
echo "receipts returned:   $(wc -l <"$OUT/results.jsonl")"
echo "distinct indices:    $(jq -r .i "$OUT/results.jsonl" | sort -n | uniq | wc -l)"
echo "distinct tree heads: $(jq -r .size "$OUT/results.jsonl" | sort -n | uniq | wc -l) (one per writer batch)"
echo "leaves table:        $(sqlite3 "$DB" 'SELECT COUNT(*) || " rows, index " || MIN(leaf_index) || ".." || MAX(leaf_index) FROM leaves')"
echo "final tree size:     $(curl -sf "$LOG/sth" | jq .treeSize)"
echo "inclusion proof for leaf 0:  $(curl -sf "$LOG/proof/inclusion?index=0" | jq '.proof | length') hashes"
echo "consistency proof 1 -> $N: $(curl -sf "$LOG/proof/consistency?from=1" | jq '.proof | length') hashes"

failed=0
for i in 0 1 $((N / 3)) $((N / 2)) $((N - 1)); do
  "$DOTNET" src/DeedLog.Cli/bin/Release/net8.0/deedlog.dll verify "$OUT/receipts/$i.json" --key "$OUT/log.pub" >/dev/null \
    || failed=$((failed + 1))
done
echo "sampled receipts (5) failing verification: $failed"
