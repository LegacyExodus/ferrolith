#!/usr/bin/env bash
# Fetches the corpus repositories listed in corpus/manifest.toml, each at its
# pinned commit, into a cache folder outside the repository (HARNESS §3).
# The engine never fetches anything (ADR-0004); this is the separate,
# network-enabled setup step.
#
#   bash corpus/fetch.sh <cache-dir> [small|full|scale|all]   (default: small)
#
# Tiers: small is the PR tier; full is small plus the nightly repositories;
# scale is the large trees for speed and memory runs; all is everything.
#
# Each repository is fetched at exactly its commit (depth 1), with line-ending
# conversion off: a converted line ending changes the bytes, and with them the
# fact ids (D14). Symlinks are checked out as small files holding the link
# target on every OS, as Git for Windows does unless symlinks are enabled, so a pinned tree is
# the same files on Linux, macOS and Windows. A folder already at the right
# commit is kept; a folder at any other commit is reported and left alone,
# never deleted.
set -u
cache="${1:?usage: fetch.sh <cache-dir> [small|full|scale|all]}"
want="${2:-small}"
manifest="$(dirname "$0")/manifest.toml"
case "$want" in small|full|scale|all) ;; *) echo "unknown tier: $want" >&2; exit 2 ;; esac
mkdir -p "$cache"

selected() { # tier of the repo -> 0 when wanted
  case "$want/$1" in
    all/*|small/small|full/small|full/full|scale/scale) return 0 ;;
    *) return 1 ;;
  esac
}

failed=0
fetch() { # name url commit tier
  local name="$1" url="$2" commit="$3" tier="$4" dest="$cache/$1"
  selected "$tier" || return 0
  if [ -d "$dest/.git" ]; then
    local have; have=$(git -C "$dest" rev-parse HEAD 2>/dev/null)
    if [ "$have" = "$commit" ]; then echo "ok     $name (already at ${commit:0:12})"; return 0; fi
    echo "STALE  $name is at ${have:0:12}, the manifest pins ${commit:0:12}; move it away and fetch again" >&2
    failed=$((failed + 1)); return 0
  fi
  git -c init.defaultBranch=pinned init -q "$dest" &&
    git -C "$dest" config core.autocrlf false &&
    git -C "$dest" config core.longpaths true &&
    git -C "$dest" config core.symlinks false &&
    git -C "$dest" remote add origin "$url" &&
    git -C "$dest" fetch -q --depth 1 origin "$commit" &&
    git -C "$dest" -c advice.detachedHead=false checkout -q FETCH_HEAD
  local have; have=$(git -C "$dest" rev-parse HEAD 2>/dev/null)
  if [ "$have" = "$commit" ]; then echo "fetched $name at ${commit:0:12}"; else echo "FAILED $name" >&2; failed=$((failed + 1)); fi
}

# The manifest is simple TOML: [[repo]] tables with one key = "value" per line.
name=""; url=""; commit=""; tier=""
flush() { [ -n "$name" ] && fetch "$name" "$url" "$commit" "$tier"; name=""; url=""; commit=""; tier=""; }
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    "[[repo]]"*) flush ;;
    name\ =*)   name=$(printf '%s' "$line" | sed -E 's/^name = "(.*)"$/\1/') ;;
    url\ =*)    url=$(printf '%s' "$line" | sed -E 's/^url = "(.*)"$/\1/') ;;
    commit\ =*) commit=$(printf '%s' "$line" | sed -E 's/^commit = "(.*)"$/\1/') ;;
    tier\ =*)   tier=$(printf '%s' "$line" | sed -E 's/^tier = "(.*)"$/\1/') ;;
  esac
done < "$manifest"
flush
[ "$failed" -eq 0 ] || { echo "$failed repositories need attention" >&2; exit 1; }
