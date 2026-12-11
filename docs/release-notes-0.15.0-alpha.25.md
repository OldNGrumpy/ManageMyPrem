# ManageMyPrem 0.15.0-alpha.25

**Alpha, for testing only: not for production.** Interfaces, the wire contract and the database schema may still change without a migration path between alpha releases.

This release follows 0.15.0-alpha.7. The versions in between were internal builds and were never published. What ManageMyPrem is and what works is described in the 0.15.0-alpha.1 and 0.15.0-alpha.7 notes (`docs/release-notes-0.15.0-alpha.1.md`, `docs/release-notes-0.15.0-alpha.7.md`); everything there still applies unless this page says otherwise.

## Patch status and reports (`docs/patch-status.md`)

- **Overview patch tiles.** Fully patched, missing security updates (with how many are missing critical ones), restart pending, scan too old and unknown, each a link to the Updates page with the matching filter. A 14-day chart shows devices missing security updates per day, and a "needs attention" list names the worst devices.
- **Patch alerts.** `scan_too_old` (a device's last scan is older than a limit you set, 3 days by default) and `missing_critical`. `missing_critical` closes only on evidence: a newer scan that shows nothing critical missing.
- **Windows update classification.** `wua.scan` reports each missing update's classification. The GUI groups updates as Critical security, Security and Non-security and has a classification column and filter. Linux counts security updates only where the package manager can tell.
- **Scan totals.** Scan results carry exact counts (`counts`), so a device missing more updates than the list holds (100 on Windows, 500 on Linux) is still counted right. Results of older clients are counted from their rows and marked as lower bounds.
- **Scan after install.** When an install or restart job ends, the server creates a read-only scan of that device, with no approval, so the status follows the change. The job page says which scan followed or why none was created.
- **Run again.** Ended jobs and batches have a "Run again" button that fills the New job form from them.
- **Updates page and device Updates tab**, with a filter on status, classification and scan age and a setting for when a scan counts as too old.
- **History retention.** The patch-status history is kept for a time you set (default 180 days, 30 days to 10 years) on Groups and settings.
- **Reports.** CSV exports (UTF-8 with BOM) of the Updates page, the Software pages and software changes, honouring the page filters. A printable patch report (`/reports/patch`) has the totals, the change over a 7, 30 or 90 day period, three trend charts with their numbers in tables, needs attention, the most widespread missing updates, alerts and software changes.

## Installed software

- The client's signed INVENTORY now carries the installed packages (Linux, dpkg and rpm) and programs (Windows), also after a finished `pkg.upgrade`. The server keeps them and a history of changes: installed, removed, upgraded, downgraded. Each change names the job that likely caused it.
- A Software page (titles across devices, with history per title), a title page, and a Software tab on each device.
- The history is kept for a time you set (default 180 days). What a device has installed now is never pruned.

## Notifications (`docs/notifications.md`)

- **E-mail alerts.** The server mails its alerts to recipients you choose, each with a minimum severity and the alert kinds they want. One mail per recipient per check, as a digest. Failed mails are retried and raise the alert `notify_failed` when given up.
- **SMTP:** no authentication, password, OAuth2 client credentials (for example Microsoft 365) or a TLS client certificate. Secrets are systemd credentials, never in the config file.
- **Notifications page** in the GUI for the recipients, the rules, a test mail and the outbox; `mmp-admin notify` does the same on the command line.
- **Scheduled patch summary.** A daily or weekly mail with the totals, the change since the previous period and the devices that need attention. It has its own time zone and catch-up rules.

## Schedules and standing approvals (`docs/gui-names-first.md`, `docs/standing-renewal.md`)

- **Schedules in the GUI.** Create and change schedules with a preview of the next occurrences and the matching devices; enable, disable, plan now and delete.
- **Monthly on a day of the month** (`BYMONTHDAY`: 1 to 31, or the last day) next to "the nth weekday".
- **Tag and class matching is a snapshot.** The devices matched by every-device, tag and class targets are stored when the schedule is saved. Devices that start matching later are not included until you choose **Update tag/class matching** (a review, then a confirm) or run `mmp-admin schedule rematch`.
- **Standing approval expiry.** The alerts `standing_expiring` (an approval ends within `standing_warn_days`, default 7, with no renewal) and `standing_expired` (it ended while a schedule or rollout still uses it).
- **Renew** (GUI button, `mmp-admin standing renew`) makes a replacement for approvers to sign, with the same scope and the full length of the original, starting 24 hours before the old one ends.
- **Automatic hand-over.** When the renewal is active and valid, the server moves the schedules and rollouts of the old approval to it, if it covers them. Otherwise nothing moves and the alert `standing_handover_blocked` says why.

## Fixes

- **apt upgrades reported every package as failed.** The executor's `systemd-run` call expanded `$` in package-step command lines. They are escaped now.
- **needrestart no longer restarts the MMP units during `pkg.upgrade`.** An upgrade that replaced a library could make needrestart restart the executor in the middle of the job, so the job ended `interrupted` although apt had finished. The client deb and rpm now ship `/etc/needrestart/conf.d/mmp-client.conf`; other services are restarted as before. On hosts without needrestart the file is unused.

## Other

- **Server `time_zone`** (optional config key, IANA name, default `UTC`): the default zone of the patch summary, of a new schedule when the browser's is unknown and of `mmp-admin schedule put --tz`. Stored times and logs stay in UTC.
- Cleaner layout of the option forms on Groups and settings.

## Upgrade

Order matters.

1. **Server first.** The new client sends INVENTORY fields (software lists, update classification, counts) that an older server refuses. Stop `mmp-serve` and `mmp-worker`, replace `mmp-server` and `mmp-admin` from the new tarball, and run `mmp-server migrate --config /etc/mmp/migrate.json`. Migrations 0023 to 0030:
   - 0023 patch status: the current state per device and the daily counts;
   - 0024 scan after install: the follow-up scans;
   - 0025 update classification: the classification of each missing Windows update;
   - 0026 installed software and its change history;
   - 0027 e-mail notifications: recipients and the outbox;
   - 0028 patch summary: the summary's recipients and schedule state;
   - 0029 schedule matching snapshot: the stored device list of a schedule;
   - 0030 standing renewals: the link from a renewal to the approval it replaces.

   **Re-apply the grants** (`mmp-admin db grants … | mariadb`) before you start the services. This is required: the run-time and retention accounts get rights on the new tables, and the new features need them. Then start both services.
2. **Admin tools.** `mmp-sign` and `mmp-approve` share the contract library (`mmp-common`) with the server. Its changes since alpha.7 are in the schema of INVENTORY and of `pkg.list_updates` and `wua.scan` results (all new fields optional); the signed objects they handle and their review output are unchanged, and so is the code of `mmp-sign` and `mmp-approve` itself. Replace them anyway so that all tools run the same version.
3. **Clients.** Update them with a signed `client.update` TASK for the alpha.25 package (`mmp-admin artifact upload`, `mmp-admin export client-update --task-id … --artifact … --version 0.15.0-alpha.25`), or reinstall. Until a client runs alpha.25 it sends no software list, classification or counts, and the needrestart and apt fixes don't apply to it. Both MSIs carry ProductVersion 0.15.0, and the installer's upgrade rule replaces an installed version of any number while keeping its state. If an update fails, reinstall the client.

**New optional configuration** in `/etc/mmp/server.json`:

- `notify` (the mail server; without it nothing is mailed): `docs/notifications.md`.
- `time_zone`: `INSTALL.md` 1.3.

**The retention account must exist** for pruning: `db.retention_dsn` and `db.retention_password_file` (`INSTALL.md` 1.1 and 1.3). Without it nothing is pruned: the patch-status and software histories and the mail outbox only grow.

## Known gaps

All known gaps of 0.15.0-alpha.7 still apply, except the ones fixed here (see Fixes). Those that remain:

- The server runs as root without systemd sandboxing (`INSTALL.md` 1.5) while it holds the device CA key and the job key. Run it on a host of its own. The server TLS CA has no name constraints, so trust it in a browser only on the machines you administer from.
- Version ordering of pre-releases (`-alpha.N`) isn't SemVer-correct against final versions yet: `0.15.0-alpha.25` sorts above `0.15.0-alpha.7`, but also above a later `0.15.0`.
- The MSI is built with wixl and signed with a self-signed certificate, so Windows warns about the publisher.
- The job label can be set in the GUI only: `mmp-admin job create` has no `--label`, and the admin API can't set one.
- GUI lists show the newest 200 rows without paging, and the audit log's filters match stored IDs, not names.
- The builder writes script tasks only: configuration items, built-in and artifact tasks still go through `mmp-admin export`. `mmp-sign` doesn't fetch open requests from the server; the request file is carried by hand.
- A schedule left on a task version that is out of the catalog records one problem per occurrence on every scheduler tick until it is moved.

New in this release:

- Installed software covers system packages (Linux) and programs from the Windows registry only. There is no per-user or Microsoft Store software. Publisher and install-date changes have no history, and software raises no alerts.
- Notifications are e-mail only (no webhooks, Teams or SMS), plain text, one mail server, one patch-summary schedule for everyone, ASCII addresses. There are no mails when an alert is resolved and no reminders for open ones.
- Reports are printed through the browser's print dialog ("save as PDF" there); there is no server-side PDF. Software-change exports are cut at 100,000 rows.
- The GUI has no form to create a new standing approval: that is still `mmp-admin standing create`, signed with `mmp-approve`. The GUI can renew an existing one.
- Tag and class matching of a schedule is not live: see Update tag/class matching above.
- Without a retention account nothing is pruned.

## Verifying the downloads

As for 0.15.0-alpha.7: the release page lists the fingerprints of the GPG release key (`ManageMyPrem-release.asc`) and of the code-signing certificate (`ManageMyPrem-codesign.cer`). Both are the same keys as for the earlier alphas. Compare them with a second channel before trusting either.

1. `gpg --import ManageMyPrem-release.asc`, then `gpg --fingerprint`: compare.
2. `gpg --verify SHA256SUMS.asc SHA256SUMS`, then `sha256sum -c SHA256SUMS` (Windows: `Get-FileHash -Algorithm SHA256 FILE` and compare).
3. Each artifact also has a detached signature, for example `gpg --verify mmp-client_0.15.0-alpha.25_amd64.deb.asc mmp-client_0.15.0-alpha.25_amd64.deb`. The deb and rpm carry no embedded package signature in this alpha.
4. MSI (Windows): `Get-AuthenticodeSignature .\mmp-client-0.15.0-alpha.25-x64.msi`.

## Licence

AGPL-3.0-only, except the brand assets (`TRADEMARKS.md`). Contributions need the CLA (`CLA.md`, `CONTRIBUTING.md`).
