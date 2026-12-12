#!/usr/bin/env bash
# Tamper demo: log three documents, verify a receipt, then quietly swap one document hash in SQLite
# the way someone with database access would, and watch the client catch it.
#
# Needs: .NET 10 SDK, curl, jq, sqlite3. Set DOTNET=/path/to/dotnet if dotnet on PATH is not 10.
set -euo pipefail

cd "$(dirname "$0")/.."
DOTNET=${DOTNET:-dotnet}
# Not the quickstart's 5080, so a log left running from the quickstart cannot take the demo's submissions.
PORT=${PORT:-5090}
LOG=http://127.0.0.1:$PORT
OUT=demo-out
DB=$OUT/data/deedlog.db

step() { printf '\n== %s\n' "$*"; }
deedlog() { "$DOTNET" src/DeedLog.Cli/bin/Release/net10.0/deedlog.dll "$@"; }
http_curl() { curl --max-time 5 "$@"; }

api_pid=""
start_api() { # expected tree size once up
  if http_curl -s -o /dev/null "$LOG/sth" 2>/dev/null; then
    echo "something already answers on $LOG, stop it or set PORT" >&2
    exit 2
  fi
  DeedLog__DatabasePath=$DB DeedLog__KeyPath=$OUT/data/log.key ASPNETCORE_URLS=$LOG \
    "$DOTNET" src/DeedLog.Api/bin/Release/net10.0/DeedLog.Api.dll >>"$OUT/api.log" 2>&1 &
  api_pid=$!
  local size
  for _ in $(seq 1 50); do
    if ! kill -0 "$api_pid" 2>/dev/null; then
      echo "api exited, see $OUT/api.log" >&2
      exit 2
    fi
    if size=$(http_curl -sf "$LOG/sth" 2>/dev/null | jq -e .treeSize); then
      [[ $size -eq $1 ]] && return 0
      echo "the log on $LOG has tree size $size, expected $1" >&2
      exit 2
    fi
    sleep 0.2
  done
  echo "api did not come up, see $OUT/api.log" >&2
  exit 2
}
stop_api() {
  if [[ -n "$api_pid" ]]; then
    kill "$api_pid" 2>/dev/null || true
    wait "$api_pid" 2>/dev/null || true
    api_pid=""
  fi
}
trap stop_api EXIT

submit() { # file, kind
  local hash
  hash=$(deedlog hash "$1")
  http_curl -sf -X POST "$LOG/entries" -H 'content-type: application/json' \
    -d "{\"documentHash\":\"$hash\",\"metadata\":{\"name\":\"$(basename "$1")\",\"kind\":\"$2\"}}"
}

step "build"
"$DOTNET" build -c Release -v quiet -nologo >/dev/null
rm -rf "$OUT"
mkdir -p "$OUT/docs" "$OUT/receipts"

step "start the log"
start_api 0
http_curl -sf "$LOG/public-key" >"$OUT/log.pub"
echo "public key: $(jq -r .publicKey "$OUT/log.pub")"

step "submit three documents"
echo "Deed of sale, plot 17, Mouza Savar, 5 decimals. Seller: A. Rahman. Buyer: S. Akter." >"$OUT/docs/deed-plot-17.txt"
echo "KYC file for client 2291. NID checked against the register on 2026-11-30." >"$OUT/docs/kyc-2291.txt"
echo "Verification report VR-0815: title chain checked back to 1962, no conflicts found." >"$OUT/docs/report-vr-0815.txt"
submit "$OUT/docs/deed-plot-17.txt" deed >"$OUT/receipts/0.json"
submit "$OUT/docs/kyc-2291.txt" kyc >"$OUT/receipts/1.json"
submit "$OUT/docs/report-vr-0815.txt" report >"$OUT/receipts/2.json"
for r in "$OUT"/receipts/*.json; do
  jq -r '"leaf \(.leafIndex)  \(.entry.metadata.name)  tree size \(.treeHead.treeSize)  proof \(.inclusionProof | length) hashes"' "$r"
done

step "verify the report's receipt offline, against the file itself"
deedlog verify "$OUT/receipts/2.json" --key "$OUT/log.pub" --document "$OUT/docs/report-vr-0815.txt"

step "an edited report no longer matches its receipt"
sed 's/no conflicts found/one conflict found/' "$OUT/docs/report-vr-0815.txt" >"$OUT/docs/report-vr-0815-edited.txt"
set +e
deedlog verify "$OUT/receipts/2.json" --key "$OUT/log.pub" --document "$OUT/docs/report-vr-0815-edited.txt"
edited_exit=$?
set -e
if [[ $edited_exit -ne 1 ]]; then
  echo "expected edited document verify to exit 1, got $edited_exit" >&2
  exit 1
fi

step "a client remembers the tree head it has seen"
http_curl -sf "$LOG/sth" >"$OUT/old-sth.json"
deedlog follow --log "$LOG" --key "$OUT/log.pub" --state "$OUT/client-state.json"

step "someone with database access swaps the document hash in leaf 1 (the KYC file)"
stop_api
echo "KYC file for client 2291. NID not checked." >"$OUT/docs/kyc-2291-swapped.txt"
echo "before: $(sqlite3 "$DB" 'SELECT document_hash FROM leaves WHERE leaf_index = 1')"
sqlite3 "$DB" "UPDATE leaves SET document_hash = '$(deedlog hash "$OUT/docs/kyc-2291-swapped.txt")' WHERE leaf_index = 1"
echo "after:  $(sqlite3 "$DB" 'SELECT document_hash FROM leaves WHERE leaf_index = 1')"

step "the log restarts on the edited table and keeps accepting documents"
start_api 3
echo "Lease agreement, Gulshan flat 4B, 2 years." >"$OUT/docs/lease-4b.txt"
submit "$OUT/docs/lease-4b.txt" lease | jq -r '"leaf \(.leafIndex)  \(.entry.metadata.name)  tree size \(.treeHead.treeSize)"'
http_curl -sf "$LOG/sth" >"$OUT/new-sth.json"
from=$(jq .treeSize "$OUT/old-sth.json")
to=$(jq .treeSize "$OUT/new-sth.json")
http_curl -sf "$LOG/proof/consistency?from=$from&to=$to" >"$OUT/proof.json"
echo "old root $(jq -r .rootHash "$OUT/old-sth.json") at size $from"
echo "new root $(jq -r .rootHash "$OUT/new-sth.json") at size $to"

step "check the new tree head against the old one"
set +e
deedlog check-consistency "$OUT/old-sth.json" "$OUT/new-sth.json" "$OUT/proof.json" --key "$OUT/log.pub"
check_exit=$?
deedlog follow --log "$LOG" --key "$OUT/log.pub" --state "$OUT/client-state.json"
follow_exit=$?
set -e
echo "check-consistency exit code: $check_exit, follow exit code: $follow_exit"

step "the old receipt still verifies against the tree head it was signed with"
deedlog verify "$OUT/receipts/1.json" --key "$OUT/log.pub" --document "$OUT/docs/kyc-2291.txt"

if [[ $check_exit -ne 1 || $follow_exit -ne 1 ]]; then
  echo "expected both checks to fail after the rewrite" >&2
  exit 1
fi
echo
echo "demo finished: the rewrite was caught"
