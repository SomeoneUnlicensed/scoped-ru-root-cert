#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

CANDIDATES="https://raw.githubusercontent.com/nrydanov/scoped-ru-root-cert/main/candidates.txt"
TLSLIST="https://raw.githubusercontent.com/koenrh/russian-trusted-root-ca/main/tls_list.csv"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -fsSL -o "$tmp/candidates.txt" "$CANDIDATES"
curl -fsSL -o "$tmp/tls_list.csv" "$TLSLIST"

{
  grep -v '^#' "$tmp/candidates.txt" | sed 's/ *\[есть\]//;s/^\*\.//'
  sed 's/^\*\.//' "$tmp/tls_list.csv"
  if [ -f extra-domains.txt ]; then cat extra-domains.txt; fi
} | awk 'NF && !seen[$1]++ {print $1}' | LC_ALL=C sort > domains.txt.new

mv domains.txt.new domains.txt
wc -l domains.txt
