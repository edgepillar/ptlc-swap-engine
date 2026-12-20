#!/usr/bin/env bash
# Check every crates.io and Git package in Cargo.lock against the OSV
# advisory database (https://osv.dev). A package from Git is looked up
# under its crates.io name and the version its revision declares, so its
# advisories are found as far as that version tells. An advisory fails
# the check unless
# scripts/advisories-allowed names it with the reason it does not reach
# the engine. A line there that no locked package matches any more fails
# the check too, so the list stays current.
#
# Needs bash, awk, curl and jq. It sends OSV only the names and versions
# of the locked packages, which Cargo.lock already publishes.
set -euo pipefail
export LC_ALL=C

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lock="$root/Cargo.lock"
allowed="$root/scripts/advisories-allowed"
api="https://api.osv.dev/v1"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# One "name<TAB>version<TAB>origin" line for each package from crates.io
# or Git; the workspace's own package has no source. A package's source
# comes after its name and version in Cargo.lock.
awk '
  /^\[\[package\]\]$/ { name = ""; version = "" }
  /^name = "/ { name = $3 }
  /^version = "/ { version = $3 }
  /^source = "/ {
    origin = ""
    if ($3 == "\"registry+https://github.com/rust-lang/crates.io-index\"") origin = "crates.io"
    else if ($3 ~ /^"git\+/) origin = "git"
    if (origin != "") {
      gsub(/"/, "", name)
      gsub(/"/, "", version)
      print name "\t" version "\t" origin
    }
  }
' "$lock" >"$work/packages"
count="$(wc -l <"$work/packages" | tr -d ' ')"
from_git="$(awk -F'\t' '$3 == "git"' "$work/packages" | wc -l | tr -d ' ')"
if [ "$count" -eq 0 ]; then
  echo "no crates.io or Git package found in $lock" >&2
  exit 1
fi

jq -R -s '
  split("\n") | map(select(length > 0) | split("\t")
    | {package: {ecosystem: "crates.io", name: .[0]}, version: .[1], origin: .[2]})
' "$work/packages" >"$work/packages.json"
jq '{queries: map({package, version})}' "$work/packages.json" >"$work/query.json"
curl -sS --fail -m 60 -X POST -H 'Content-Type: application/json' \
  --data @"$work/query.json" "$api/querybatch" >"$work/answer.json"

answered="$(jq '.results | length' "$work/answer.json")"
if [ "$answered" -ne "$count" ]; then
  echo "OSV answered $answered of $count queries" >&2
  exit 1
fi
if jq -e '[.results[] | select(.next_page_token)] | length > 0' "$work/answer.json" >/dev/null; then
  echo "OSV split an answer into pages; this script reads only the first" >&2
  exit 1
fi

# One "id<TAB>name version" line for each advisory of a locked package,
# with "(git)" after a package from Git.
jq -r --slurpfile packages "$work/packages.json" '
  [$packages[0], .results] | transpose[]
  | "\(.[0].package.name) \(.[0].version)\(if .[0].origin == "git" then " (git)" else "" end)" as $package
  | (.[1].vulns // [])[] | "\(.id)\t\($package)"
' "$work/answer.json" | sort -u >"$work/found"

# The ids the allow list names, without comments and blank lines.
sed -e 's/#.*//' "$allowed" | awk 'NF { print $1 }' | sort -u >"$work/allowed"

failed=0
while IFS=$'\t' read -r id package; do
  details="$(curl -sS --fail -m 30 "$api/vulns/$id")"
  if [ "$(jq -r '.withdrawn // empty' <<<"$details")" != "" ]; then
    echo "withdrawn: $id ($package)"
    continue
  fi
  summary="$(jq -r '.summary // "no summary"' <<<"$details")"
  if grep -qxF "$id" "$work/allowed"; then
    echo "allowed: $id $package: $summary"
  else
    echo "ADVISORY: $id $package: $summary"
    failed=1
  fi
done <"$work/found"

cut -f1 "$work/found" | sort -u >"$work/found-ids"
while read -r id; do
  echo "STALE: $id is allowed, but no locked package has it any more"
  failed=1
done < <(comm -23 "$work/allowed" "$work/found-ids")

if [ "$failed" -ne 0 ]; then
  echo "== $count locked crates checked ($from_git from Git): update the crates above, or allow an advisory in scripts/advisories-allowed with the reason it does not reach the engine" >&2
  exit 1
fi
echo "== $count locked crates checked against OSV ($from_git from Git)"
