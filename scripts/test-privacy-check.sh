#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Tests for scripts/privacy-check.sh and the pre-push hook (N372): every way of listing what a push sends must
# either scan it or refuse (exit 2), never pass without scanning. Runs in a throwaway repository with its own
# pattern file; needs only git and sh.
#
#   sh scripts/test-privacy-check.sh
set -eu
SRC=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
fails=0

export GIT_CONFIG_NOSYSTEM=1 HOME="$W/home" GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.test \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.test
mkdir -p "$HOME"
git config --global init.defaultBranch main
git config --global advice.detachedHead false
printf '# test patterns\nSECRETHOST\nallow ALLOWED.md SECRETHOST\n' > "$W/patterns.txt"
export MMP_PRIVACY_PATTERNS="$W/patterns.txt"

R="$W/repo"
git init -q "$R"
mkdir -p "$R/scripts"
cp "$SRC/privacy-check.sh" "$SRC/pre-push" "$R/scripts/"
cd "$R"
printf 'scripts/\n' > .git/info/exclude
z=0000000000000000000000000000000000000000
git init -q --bare "$W/remote.git"
git remote add origin "$W/remote.git"   # a named remote: its tracking refs count as published

commit() { # $1 file, $2 content, $3 message
  printf '%s\n' "$2" > "$1"; git add "$1"; git commit -q -m "$3"; git rev-parse HEAD
}
c1=$(commit a.txt "clean" "first")
c2=$(commit b.txt "SECRETHOST in a file" "second")   # private data in history
c3=$(commit b.txt "gone" "third")                     # removed again; the tip is clean
c4=$(commit ALLOWED.md "SECRETHOST is allowed here" "fourth")
git checkout -q -b side "$c1"
s1=$(commit s.txt "side" "side commit")
git checkout -q main

expect() { # $1 expected exit, $2 name, rest: command (stdin from $IN)
  want=$1; name=$2; shift 2
  set +e; "$@" < "$IN" > "$W/out" 2>&1; got=$?; set -e
  if [ "$got" = "$want" ]; then echo "ok   $name"; else echo "FAIL $name: exit $got, want $want"; sed 's/^/     /' "$W/out"; fails=$((fails + 1)); fi
}
pp() { sh scripts/privacy-check.sh --pre-push "$@"; }
line() { printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" > "$W/in"; IN="$W/in"; }
IN=/dev/null

# new branch: everything reachable is scanned, including c2 in the history
line refs/heads/main "$c4" refs/heads/main "$z";              expect 1 "new branch scans the whole history" pp origin
line refs/heads/side "$s1" refs/heads/side "$z";              expect 0 "new clean branch" pp origin
# a remote commit this repository doesn't have (the 0.15.0-alpha.1 incident): scan everything, don't pass
line refs/heads/main "$c4" refs/heads/main 1111111111111111111111111111111111111111
expect 1 "unknown remote sha scans everything" pp origin
# known, ancestor: only the range
line refs/heads/main "$c4" refs/heads/main "$c3";             expect 0 "fast-forward scans only the range" pp origin
line refs/heads/main "$c4" refs/heads/main "$c1";             expect 1 "fast-forward range with a hit" pp origin
# known, not an ancestor (forced push): scan everything not on the remote's tracking refs
line refs/heads/main "$c4" refs/heads/main "$s1";             expect 1 "forced push scans everything" pp origin
# remote-tracking refs of the pushed-to remote count as published; another remote's don't
git update-ref refs/remotes/origin/main "$c3"
line refs/heads/main "$c4" refs/heads/main 1111111111111111111111111111111111111111
expect 0 "unknown remote sha, history already on origin" pp origin
git update-ref refs/remotes/backup/main "$c3"
git update-ref -d refs/remotes/origin/main
expect 1 "another remote's tracking refs don't count" pp origin
expect 1 "a URL remote trusts no tracking ref" pp https://example.test/repo.git
git update-ref -d refs/remotes/backup/main
# tags
git tag light "$c1"
git tag -a -m "release with SECRETHOST in the message" annotated "$c1"
git tag -a -m "clean release" cleantag "$c1"
line refs/tags/light "$c1" refs/tags/light "$z";              expect 0 "lightweight tag" pp origin
line refs/tags/annotated "$(git rev-parse annotated)" refs/tags/annotated "$z"
expect 1 "annotated tag message is scanned" pp origin
line refs/tags/cleantag "$(git rev-parse cleantag)" refs/tags/cleantag "$z"
expect 0 "clean annotated tag" pp origin
# deletion sends nothing
line "(delete)" "$z" refs/heads/old "$c4";                    expect 0 "deletion" pp origin
# anything that can't be listed refuses
line refs/heads/main 2222222222222222222222222222222222222222 refs/heads/main "$z"
expect 2 "unknown local sha refuses" pp origin
line refs/heads/main "$(git rev-parse HEAD^{tree})" refs/heads/main "$z"
expect 2 "a tree instead of a commit refuses" pp origin
IN=/dev/null
expect 2 "--push with a range refuses" sh scripts/privacy-check.sh --push "$c1..$c4"
expect 2 "--push with an unknown revision refuses" sh scripts/privacy-check.sh --push nosuchbranch
expect 1 "--push scans history" sh scripts/privacy-check.sh --push main
expect 0 "--push of a clean branch" sh scripts/privacy-check.sh --push side
expect 0 "--rev of a clean tree" sh scripts/privacy-check.sh --rev "$c4"
expect 1 "--rev of a tree with a hit" sh scripts/privacy-check.sh --rev "$c2"
expect 2 "missing pattern file refuses" env MMP_PRIVACY_PATTERNS="$W/missing.txt" sh scripts/privacy-check.sh --push side

# the hook end to end, with real pushes to a bare repository
cp scripts/pre-push .git/hooks/pre-push; chmod +x .git/hooks/pre-push
expect 1 "hook refuses a branch with private history" git push -q origin main
if git --git-dir="$W/remote.git" rev-parse -q --verify refs/heads/main >/dev/null; then
  echo "FAIL the refused push reached the remote"; fails=$((fails + 1)); else echo "ok   the refused push sent nothing"; fi
expect 0 "hook allows a clean branch" git push -q origin side:main
# the remote gains a commit this repository never fetched; a forced push must still be scanned
G="$W/other"; git clone -q "$W/remote.git" "$G"
git -C "$G" commit -q --allow-empty -m "made elsewhere"; git -C "$G" push -q origin main
git update-ref -d refs/remotes/origin/main 2>/dev/null || true
expect 1 "hook scans a forced push over an unknown remote commit" git push -q --force origin main
git checkout -q -b clean "$c1"
c5=$(commit c.txt "clean too" "fifth")
expect 0 "hook allows a forced push of clean history" git push -q --force origin clean:main
git push -q origin clean:spare >/dev/null
expect 0 "hook allows a branch deletion" git push -q origin :spare

if [ "$fails" = 0 ]; then echo "all privacy-check tests passed"; else echo "$fails privacy-check test(s) failed"; exit 1; fi
