#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
# deb prerm / rpm %preun: stop and disable only on removal (deb "remove", rpm $1 = 0), never on upgrade.
case "$1" in
  remove|purge|0)
    systemctl disable --now mmp-agent.service mmp-egress.service mmp-executor.service mmp-watchdog.timer >/dev/null 2>&1 || true
    if command -v semanage >/dev/null 2>&1; then semanage fcontext -d '/usr/lib/mmp(/.*)?' >/dev/null 2>&1 || true; fi ;;
esac
exit 0
