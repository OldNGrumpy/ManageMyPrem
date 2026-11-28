#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# privacy-check (N367): refuses a tree or a push that contains private lab data, such as host names, addresses,
# installation and device IDs, e-mail addresses or key IDs. The patterns are not in the repository: one extended
# regular expression per line in the file named by MMP_PRIVACY_PATTERNS (default bin/lab/privacy-patterns.txt,
# which .gitignore keeps out). Lines starting with # are comments. "allow PATH REGEX" lets REGEX occur in PATH
# (for example the owner's name in TRADEMARKS.md).
#
#   scripts/privacy-check.sh                   the working tree (tracked and untracked, not ignored)
#   scripts/privacy-check.sh --rev REV         the tree of REV
#   scripts/privacy-check.sh --push RANGE...   trees and commit messages of the commits a push sends (pre-push)
#
# Exit 0: no hits. Exit 1: hits (printed). Exit 2: no pattern file, or the pattern file is tracked.
set -eu
ROOT=$(git rev-parse --show-toplevel)
PAT=${MMP_PRIVACY_PATTERNS:-$ROOT/bin/lab/privacy-patterns.txt}
if [ ! -r "$PAT" ]; then
  echo "privacy-check: no pattern file at $PAT (set MMP_PRIVACY_PATTERNS); refusing" >&2
  exit 2
fi
case "$PAT" in "$ROOT"/*)
  rel=${PAT#"$ROOT"/}
  if git -C "$ROOT" ls-files --error-unmatch -- "$rel" >/dev/null 2>&1; then
    echo "privacy-check: the pattern file $rel is tracked by git; it must stay out of the repository" >&2
    exit 2
  fi ;;
esac
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
tr -d '\r' < "$PAT" | grep -v -e '^#' -e '^allow ' -e '^[[:space:]]*$' > "$T/pats" || true
tr -d '\r' < "$PAT" | grep '^allow ' | sed 's/^allow //' > "$T/allow" || true
[ -s "$T/pats" ] || { echo "privacy-check: $PAT has no patterns; refusing" >&2; exit 2; }

# filter "PATH:LINE:TEXT" hits through the allow list
filter() {
  awk -v allow="$T/allow" '
    BEGIN { n = 0; while ((getline l < allow) > 0) { i = index(l, " "); if (i > 0) { p[n] = substr(l, 1, i - 1); r[n] = substr(l, i + 1); n++ } } }
    { path = $0; sub(/:.*/, "", path); text = $0; sub(/^[^:]*:[^:]*:/, "", text); ok = 0
      for (k = 0; k < n; k++) if (path == p[k] && text ~ r[k]) ok = 1
      if (!ok) print }'
}

hits=0
scan_tree() { # $1: REV or empty (working tree)
  if [ -z "$1" ]; then
    (cd "$ROOT" && git grep -I -n -E --untracked -f "$T/pats" -- . ':!bin/' || true) | filter > "$T/out"
  else
    (cd "$ROOT" && git grep -I -n -E -f "$T/pats" "$1" -- . || true) | sed "s|^$1:||" | filter > "$T/out"
  fi
  if [ -s "$T/out" ]; then
    echo "privacy-check: hits in ${1:-the working tree}:"
    cat "$T/out"
    hits=1
  fi
}

case "${1:-}" in
  "") scan_tree "" ;;
  --rev) scan_tree "${2:?--rev REV}" ;;
  --push)
    shift
    for range in "$@"; do
      for c in $(git -C "$ROOT" rev-list $range); do
        if git -C "$ROOT" log -1 --format=%B "$c" | grep -n -E -f "$T/pats" > "$T/msg"; then
          echo "privacy-check: hits in the message of commit $c:"
          cat "$T/msg"
          hits=1
        fi
        scan_tree "$c" # every commit's tree: history is published too
      done
    done ;;
  *) echo "usage: privacy-check.sh [--rev REV | --push RANGE...]" >&2; exit 2 ;;
esac
[ "$hits" = 0 ] && echo "privacy-check: no hits"
exit "$hits"
