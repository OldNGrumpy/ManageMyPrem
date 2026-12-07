# Patch status: missing updates and what is installed

Steps 1 and 2 of the patch status plan: the server keeps, per device, what its newest scan reported missing and what its inventories say is installed, with history. This page describes the data layer (package `mmp-server/internal/patchstate`, migration 0023). The GUI on top of it comes next.

## Where the data comes from

Only objects the server has already verified against the device's executor key are used, and each is used inside the intake transaction that stores it, so the state and the object it comes from are stored together or not at all.

| Object | Used when | Feeds |
|---|---|---|
| RESULT of `wua.scan` / `pkg.list_updates` | state `finished` and `structured_valid` true | `device_scan`, `device_missing`, `patch_daily` |
| the same, `failed`, `interrupted` or `refused`, or `finished` without valid structured | always | `device_scan.last_failed_at`, `last_failure` only |
| RESULT of `wua.install` / `pkg.upgrade` | `finished` and `structured_valid` true | `device_scan.changed_since`; for `wua.install` the KBs reported `installed` (`kb_installs`) |
| INVENTORY | accepted (full, or delta merged onto the stored sections) | `device_os`, `device_os_history`, `device_kbs` |

The task action of a result is taken from the job's stored TASK (`catalog_items`), never from the result. Expired and cancelled jobs never ran a scan and change nothing.

## What is stored

- **`device_scan`**, one row per device: the newest successful scan (job, `scanned_at` = the result's `finished_at`, source (`source_used` for Windows, the package manager for Linux), WSUS endpoint, truncated, `security_known`), its totals `n_critical`, `n_security`, `n_other`, `n_total`, `exact`, and the newest failed scan. A scan older than the stored one (by `finished_at`) is ignored; a failed or invalid scan never replaces the list.
  - Windows: critical = MSRC severity Critical; security = Important + Moderate + Low; other = no severity.
  - Linux: critical doesn't apply (NULL); security = packages marked security, NULL when the package manager can't tell (`security_known` false, zypper); other = the rest.
  - The totals come from the result's `counts` when it has them (clients from this change on), so a device missing more than the 100 (Windows) or 500 (Linux) listed updates is counted exactly. A result from an older client is counted from its rows; if its list was truncated, `exact` is false and the totals are lower bounds.
- **`device_missing`**: the listed updates of that scan, replaced as a whole. Windows: update ID, KB, title, severity, categories, size, restart behaviour. Linux: package, installed and new version, security.
- **`patch_daily`**, one row per UTC day and device: the totals of the newest scan of that day, for trends.
- **`changed_since`**: set when a `wua.install` or `pkg.upgrade` finishes after the stored scan; the list is then known to be stale until the next scan, which clears it (unless the install finished after that scan too).
- **`device_os`**: family, OS ID and version (Linux), version, build `major.minor.build.ubr`, edition, display version and product name (Windows), kernel (Linux), restart pending and its sources, `collected_at`. A section an inventory lacks keeps the stored values.
- **`device_os_history`**: a row whenever version, build or kernel changes (old and new, at the inventory's `collected_at`). The first inventory writes none.
- **`device_kbs`**: each KB of `updates.qfe` with first seen, last seen, removed (no longer listed; cleared if it comes back) and `baseline` (listed in the device's first hotfix list, so not known to be newly installed). An inventory without a hotfix list (the client couldn't read it) changes no KB.
- **`kb_installs`** and `device_kbs.installed_job`: the newest finished `wua.install` that reported the KB installed. The KB may show up in an inventory before or after the result arrives; both orders end with the job linked.
- Linux repositories are read from the stored inventory when shown; they have no table.

## Backfill

At start the worker runs `patchstate.Backfill` once and logs one line (`patch status backfill: N results of M devices, K inventories`). It fills devices that have no state yet from `job_results` (with the `structured_valid` stored at intake) and `inventory_latest`, by replaying the intake functions, which ignore anything older than or equal to what is stored; running it again, or while results come in, changes nothing. Old inventories aren't kept, so KB history starts at the backfilled inventory and its KBs are the baseline.

## Status of a device

`patchstate.Fleet` gives each active device one status. The first rule that matches wins:

1. **never scanned**: no successful scan.
2. **scan too old**: the newest successful scan is older than the option below; its counts aren't trusted any more.
3. **missing critical**: critical updates missing (Windows).
4. **missing security**: security updates missing.
5. **restart pending**: the inventory says a restart is pending.
6. **unknown**: Linux where the package manager can't tell security updates apart, with updates pending.
7. **up to date**: otherwise. Updates counted as "other" alone don't change the status; the counts show them.

An install since the scan (`changed_since`) doesn't change the status; it is shown as a reason to scan again.

## The option

"A scan is too old after": `server_options.scan_max_age_s`, default 259200 s (3 days), 3600 s to 365 days. It is changed through `patchstate.SetOption`, which validates the value and writes an `option.set` audit row with the old and new value.

## Database grants

The run-time account gets INSERT and the changing columns on the new tables (`mmp-server/internal/db/grants.go`); `device_missing` also DELETE. Re-apply the grants after `mmp-server migrate` (`mmp-admin db grants`).
