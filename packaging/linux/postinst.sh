#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
# deb postinst / rpm %post: accounts, tcp_diag (L18), units; services start only once mmp-client-setup put
# trust.json in place, and are restarted on upgrade (the executor's client.update runs this through dpkg/rpm).
set -e
getent passwd mmp-agent >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin mmp-agent
getent passwd mmp-egress >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin mmp-egress
modprobe tcp_diag 2>/dev/null || true
install -d -m 0700 /var/lib/mmp-executor
# N241: the task run directories, writable for the ProtectSystem=strict executor (ReadWritePaths)
(umask 077; mkdir -p /var/lib/private/mmp-tasks /var/lib/mmp-tasks) && chmod 0711 /var/lib/mmp-tasks
# SELinux (LLD Client 2.1.2, L1): until the mmp-selinux module exists, the binaries get bin_t, so systemd starts them
# as unconfined_service_t. From lib_t they stay init_t: no execmem (SQLite runs under wazero) and no network.
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
  if command -v semanage >/dev/null 2>&1; then
    semanage fcontext -a -t bin_t '/usr/lib/mmp(/.*)?' 2>/dev/null || semanage fcontext -m -t bin_t '/usr/lib/mmp(/.*)?' || true
  fi
  restorecon -R /usr/lib/mmp 2>/dev/null || true
  if ! ls -Z /usr/lib/mmp/mmp-executor 2>/dev/null | grep -q ':bin_t:'; then
    chcon -t bin_t /usr/lib/mmp/mmp-* 2>/dev/null || true
    echo "mmp-client: semanage not found; bin_t set with chcon only (lost on a full relabel)" >&2
  fi
fi
systemctl daemon-reload || true
systemctl enable mmp-executor.service mmp-agent.service mmp-egress.service mmp-watchdog.timer >/dev/null 2>&1 || true
if [ -e /etc/mmp/trust.json ]; then
  systemctl restart mmp-egress.service mmp-executor.service || true
  systemctl restart mmp-agent.service || true
  systemctl start mmp-watchdog.timer || true
fi
exit 0
