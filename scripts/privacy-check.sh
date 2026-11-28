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
#   scripts/privacy-check.sh                    the working tree (tracked and untracked, not ignored)
#   scripts/privacy-check.sh --rev REV          the tree of REV
#   scripts/privacy-check.sh --push REV...      trees and messages of every commit reachable from REV that no
#                                               remote-tracking ref has (what a push of REV would send)
#   scripts/privacy-check.sh --pre-push REMOTE  the git pre-push hook: reads "LREF LSHA RREF RSHA" lines on stdin
#
# For each pushed ref, --pre-push scans RSHA..LSHA when RSHA is a commit this repository has and an ancestor of
# LSHA. Otherwise (a new ref, a remote commit unknown here, a forced push) it scans every commit reachable from LSHA
# that isn't on a remote-tracking ref of REMOTE (all of them when REMOTE is a URL). Annotated tag messages are
# scanned too. Deletions send nothing.
#
# Exit 0: no hits. Exit 1: hits (printed). Exit 2: refused without a complete scan (no pattern file, the pattern
# file is tracked, a revision that doesn't resolve, or any git error while listing commits). It fails closed.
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

refuse() { echo "privacy-check: $*; refusing" >&2; exit 2; }
z=0000000000000000000000000000000000000000
: > "$T/revs"

commit_of() { # $1: object name -> the commit it peels to, or refuse
  git -C "$ROOT" rev-parse -q --verify "$1^{commit}" 2>/dev/null || refuse "$1 is not a commit or a tag of a commit in this repository"
}

# list_new LOCAL REMOTE-PATTERN: commits reachable from LOCAL that no ref under refs/remotes/REMOTE-PATTERN has
list_new() {
  if [ -n "$2" ]; then
    git -C "$ROOT" rev-list "$1" --not --remotes="$2" >> "$T/revs" || refuse "git rev-list $1 --not --remotes=$2 failed"
  else
    git -C "$ROOT" rev-list "$1" >> "$T/revs" || refuse "git rev-list $1 failed"
  fi
}

scan_tag() { # $1: object; annotated tag messages are published too
  if [ "$(git -C "$ROOT" cat-file -t "$1" 2>/dev/null)" = tag ]; then
    git -C "$ROOT" cat-file tag "$1" > "$T/tag" || refuse "can't read tag $1"
    if grep -n -E -f "$T/pats" "$T/tag" > "$T/msg"; then
      echo "privacy-check: hits in tag $1:"
      cat "$T/msg"
      hits=1
    fi
  fi
}

scan_revs() {
  n=0
  for c in $(sort -u "$T/revs"); do
    n=$((n + 1))
    git -C "$ROOT" log -1 --format=%B "$c" > "$T/body" || refuse "can't read commit $c"
    if grep -n -E -f "$T/pats" "$T/body" > "$T/msg"; then
      echo "privacy-check: hits in the message of commit $c:"
      cat "$T/msg"
      hits=1
    fi
    scan_tree "$c" # every commit's tree: history is published too
  done
  echo "privacy-check: $n commit(s) scanned"
}

case "${1:-}" in
  "") scan_tree "" ;;
  --rev) scan_tree "${2:?--rev REV}" ;;
  --push)
    shift
    [ $# -gt 0 ] || refuse "--push needs a revision"
    for r in "$@"; do
      commit_of "$r" > /dev/null
      scan_tag "$r"
      list_new "$r" "*"
    done
    scan_revs ;;
  --pre-push)
    remote=${2:-}
    pattern=""
    # a named remote: its remote-tracking refs are already published; a URL: trust nothing
    if [ -n "$remote" ] && git -C "$ROOT" remote | grep -qxF -- "$remote"; then pattern="$remote/*"; fi
    while read -r lref lsha rref rsha; do
      [ -n "${lsha:-}" ] || continue
      [ "$lsha" = "$z" ] && continue # deleting a remote ref sends nothing
      lc=$(commit_of "$lsha") || exit 2
      scan_tag "$lsha"
      if [ "$rsha" != "$z" ] && rc=$(git -C "$ROOT" rev-parse -q --verify "$rsha^{commit}" 2>/dev/null) \
         && git -C "$ROOT" merge-base --is-ancestor "$rc" "$lc" 2>/dev/null; then
        git -C "$ROOT" rev-list "$rc..$lc" >> "$T/revs" || refuse "git rev-list $rc..$lc failed"
      elif [ -n "$pattern" ]; then
        list_new "$lc" "$pattern"
      else
        list_new "$lc" ""
      fi
    done
    scan_revs ;;
  *) echo "usage: privacy-check.sh [--rev REV | --push REV... | --pre-push REMOTE < refs]" >&2; exit 2 ;;
esac
[ "$hits" = 0 ] && echo "privacy-check: no hits"
exit "$hits"
