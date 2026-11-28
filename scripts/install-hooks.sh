#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Installs the pre-push privacy check (N367) into this clone's .git/hooks.
set -eu
ROOT=$(git rev-parse --show-toplevel)
cp "$ROOT/scripts/pre-push" "$(git rev-parse --git-path hooks)/pre-push"
chmod +x "$(git rev-parse --git-path hooks)/pre-push"
echo "pre-push hook installed; pattern file: ${MMP_PRIVACY_PATTERNS:-$ROOT/bin/lab/privacy-patterns.txt}"
