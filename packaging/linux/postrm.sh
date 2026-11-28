#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
# deb postrm purge: the state goes too (the executor key, the journal, the agent identity). A plain remove keeps it.
case "$1" in
  purge) rm -rf /var/lib/mmp-executor /var/lib/mmp-agent /var/lib/mmp-tasks /etc/mmp ;;
esac
systemctl daemon-reload >/dev/null 2>&1 || true
exit 0
