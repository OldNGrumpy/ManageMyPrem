# Patch status: missing updates and what is installed

Steps 1 and 2 of the patch status plan: the server keeps, per device, what its newest scan reported missing and what its inventories say is installed, with history. This page describes the data layer (package `mmp-server/internal/patchstate`, migration 0023). The GUI on top of it is described further down. Installed packages and programs (step 4, package `mmp-server/internal/software`, migration 0026) have their own section, "Installed software".

## Where the data comes from

Only objects the server has already verified against the device's executor key are used, and each is used inside the intake transaction that stores it, so the state and the object it comes from are stored together or not at all.

| Object | Used when | Feeds |
|---|---|---|
| RESULT of `wua.scan` / `pkg.list_updates` | state `finished` and `structured_valid` true | `device_scan`, `device_missing`, `patch_daily` |
| the same, `failed`, `interrupted` or `refused`, or `finished` without valid structured | always | `device_scan.last_failed_at`, `last_failure` only |
| RESULT of `wua.install` / `pkg.upgrade` | `finished` and `structured_valid` true | `device_scan.changed_since`; for `wua.install` the KBs reported `installed` (`kb_installs`) |
| INVENTORY | accepted (full, or delta merged onto the stored sections) | `device_os`, `device_os_history`, `device_kbs`; `packages`/`programs` feed the installed software (see "Installed software") |
| RESULT of `wua.install` / `pkg.upgrade` (`finished`, `failed`, `interrupted`) or `system.reboot` (`finished`, list stale) | option `scan_after_install` on | `scan_followups` (see "Scan after install") |

The task action of a result is taken from the job's stored TASK (`catalog_items`), never from the result. Expired and cancelled jobs never ran a scan and change nothing.

## What is stored

- **`device_scan`**, one row per device: the newest successful scan (job, `scanned_at` = the result's `finished_at`, source (`source_used` for Windows, the package manager for Linux), WSUS endpoint, truncated, `security_known`), its totals `n_critical`, `n_security`, `n_other`, `n_total`, `exact`, and the newest failed scan. A scan older than the stored one (by `finished_at`) is ignored; a failed or invalid scan never replaces the list.
  - Windows: critical = MSRC severity Critical; security = Important + Moderate + Low; other = no severity. The GUI calls the three groups **Critical security**, **Security** and **Non-security** (decided 8 Dec 2026: "Critical" alone would be confused with the Microsoft Update classification "Critical Updates", which are non-security fixes).
  - Linux: critical doesn't apply (NULL); security = packages marked security, NULL when the package manager can't tell (`security_known` false, zypper); other = the rest.
  - The totals come from the result's `counts` when it has them (clients from this change on), so a device missing more than the 100 (Windows) or 500 (Linux) listed updates is counted exactly. A result from an older client is counted from its rows; if its list was truncated, `exact` is false and the totals are lower bounds.
- **`device_missing`**: the listed updates of that scan, replaced as a whole. Windows: update ID, KB, title, severity, categories, classification, size, restart behaviour. Linux: package, installed and new version, security.
- **`patch_daily`**, one row per UTC day and device: the totals of the newest scan of that day, for trends.
- **`changed_since`**: set when a `wua.install` or `pkg.upgrade` finishes after the stored scan; the list is then known to be stale until the next scan, which clears it (unless the install finished after that scan too).
- **`device_os`**: family, OS ID and version (Linux), version, build `major.minor.build.ubr`, edition, display version and product name (Windows), kernel (Linux), restart pending and its sources, `collected_at`. A section an inventory lacks keeps the stored values.
- **`device_os_history`**: a row whenever version, build or kernel changes (old and new, at the inventory's `collected_at`). The first inventory writes none.
- **`device_kbs`**: each KB of `updates.qfe` with first seen, last seen, removed (no longer listed; cleared if it comes back) and `baseline` (listed in the device's first hotfix list, so not known to be newly installed). An inventory without a hotfix list (the client couldn't read it) changes no KB.
- **`kb_installs`** and `device_kbs.installed_job`: the newest finished `wua.install` that reported the KB installed. The KB may show up in an inventory before or after the result arrives; both orders end with the job linked.
- Linux repositories are read from the stored inventory when shown; they have no table.

## Classification (Windows)

Each missing Windows update also has its Microsoft Update classification (migration 0025, `device_missing.classification`; keys and labels in `patchstate/classification.go`): Security Updates, Critical Updates, Update Rollups, Updates, Definition Updates, Feature Packs, Service Packs, Upgrades, Drivers, Tools, Other. It is shown and filtered on, but never changes the counts or the status, which follow the MSRC severity.

- A current client sends `classification` per update in `wua.scan` (optional in the contract). It is taken from the update's category of type `UpdateClassification` by its fixed category ID, so it works on Windows in any language; an unknown ID or none is `other`; with several, the first in the contract's key order.
- A result without it (older clients) gets it from the English category names; a localized name gives none (shown as a dash). Migration 0025 fills existing rows the same way.
- A new client's results are refused by a server older than this change (unknown member): update the server first.

## Backfill

At start the worker runs `patchstate.Backfill` once and logs one line (`patch status backfill: N results of M devices, K inventories`). It fills devices that have no state yet from `job_results` (with the `structured_valid` stored at intake) and `inventory_latest`, by replaying the intake functions, which ignore anything older than or equal to what is stored; running it again, or while results come in, changes nothing. Old inventories aren't kept, so KB history starts at the backfilled inventory and its KBs are the baseline.

## Status of a device

`patchstate.Fleet` gives each active device one status. The first rule that matches wins:

1. **never scanned**: no successful scan.
2. **scan too old**: the newest successful scan is older than the option below; its counts aren't trusted any more.
3. **missing critical** (shown as "Missing critical security"): critical security updates missing (Windows).
4. **missing security**: security updates missing.
5. **restart pending**: the inventory says a restart is pending.
6. **unknown**: Linux where the package manager can't tell security updates apart, with updates pending.
7. **up to date**: otherwise. Updates counted as "other" alone don't change the status; the counts show them.

An install since the scan (`changed_since`) doesn't change the status; it is shown as a reason to scan again.

## The option

"A scan is too old after": `server_options.scan_max_age_s`, default 259200 s (3 days), 3600 s to 365 days. It is changed through `patchstate.SetOption`, which validates the value and writes an `option.set` audit row with the old and new value.

## Retention of the history

The history tables are kept for the server option `patch_retention_s` (seconds in `server_options`; set in the GUI on "Groups and settings" under "Patch status" in days; default 180 days, range 30 days to 10 years (the Overview chart needs 14); manage-devices permission; each change is an `option.set` audit row with the old and new value; it is separate from the installed-software option). `patchstate.Prune(ctx, d, now, limit)` removes, with the cut at now minus the option:

- `patch_daily` rows of UTC days before the cut's day;
- `device_os_history` rows with `at` before the cut, except each device's newest row (so the last operating-system change of a device stays visible);
- `device_kbs` rows of KBs no longer listed (`removed_at` set) that were removed before the cut. A KB the device has now (`removed_at` NULL) is never removed, however old; if a pruned KB comes back it is a new first sighting;
- `kb_installs` rows finished before the cut that no `device_kbs` row names as its `installed_job`, so the "installed by" of a kept KB stays valid, however old the install. Older installs of the same KB, and those of pruned KBs, go;
- `scan_followups` rows that are closed (not `open`) with `closed_at` before the cut. Open wishes are never removed.

`device_scan`, `device_missing` and `device_os` are the current state and are never pruned. Rows of retired devices follow the same age rules. The worker runs the prune every hour in the retention block, after the installed-software prune, with the retention account (`db.retention_dsn`), at most 10,000 rows of each kind per call and repeating until a call removes less, and logs the counts. The retention account has DELETE and SELECT on the five tables (and SELECT on `server_options`); it has no INSERT or UPDATE there and no DELETE on the three current-state tables. The run-time account still has no DELETE on any of them (except `device_missing`, which it replaces). Without `retention_dsn` nothing is pruned (the settings page says so). No migration; re-apply the grants (`mmp-admin db grants`) so the retention account gets the new rights. An `installed_job` link made at the moment a prune deletes the record it names would show the KB without an install time; that is harmless and does not recur.

## Scan after install

After an update install has run on a device, the server scans the device by itself, so the Updates pages show the state after the install instead of the list from before it (migration 0024, `patchstate/followup.go`).

- **The wish, at intake.** In the transaction that stores a RESULT (never in Backfill), `patchstate.WantScan` records one row in `scan_followups` per trigger job:
  - a `wua.install` or `pkg.upgrade` that ran: `finished`, `failed` or `interrupted` (with or without valid structured; a failed install may have changed the device). `refused`, `expired` and `cancelled` changed nothing and want nothing;
  - a `finished` `system.reboot` while the stored scan is marked stale (`changed_since`): the restart completes what an install staged. The scan is of the stored scan's kind.

  The trigger job is the primary key, so a duplicate RESULT (acked without storing), a second run of the same job or a RESULT promoted again after a restore adds nothing. Scans never trigger, so a follow-up's own result doesn't either. The serve process may have no job key; it only records the wish.
- **The scan, in the worker.** Each worker tick (after the sweep) takes the open rows; with none it costs one indexed query. Per device, in one transaction holding the device's `device_scan` row (as the intake does):
  1. rows whose trigger finished at or before the stored scan (`scanned_at`, the rule of `changed_since`) are **covered** by that scan;
  2. a row whose follow-up job exists already (`uq_origin`) is closed with that job: never a second scan for one trigger;
  3. while a scan job of the device is open (not ended and allowed to start; one planned for later, e.g. by a schedule, doesn't count), the rows wait; its result covers them, or it ends without one and the next tick creates the scan;
  4. after a restore, a finished scan RESULT kept in quarantine (reason recovery: the restored database lacks its job) that finished after the trigger covers it, so the device isn't scanned a second time for it;
  5. otherwise one scan job is created for all open rows of the device (several installs collapse into one scan): `wua.scan` after `wua.install`, `pkg.list_updates` after `pkg.upgrade`, the stored scan's kind after a restart.
- **The task.** Among the active, unrevoked catalog tasks with that built-in action that run on the device's OS family: the active version of the task (by task ID) that ran the device's newest stored scan, else the only one that fits, else none. Default parameters, start now, valid for 6 hours (time for a restart or a device that is offline for a while) within the device's baseline `max_validity_s.default`; one hour for a device whose classes aren't in the baseline.
- **Only read-only, never an approval.** The job is created with `jobs.Request.Unattended`: `jobs.Creator` refuses it unless the task's effective risk on the device is read-only and the job needs no approval (mode none). A job the server creates on its own is never a change or privileged job.
- **Names.** `origin` is `followup`; `origin_ref` and `created_by` are `followup:<trigger job ID>` (the newest trigger when several collapse). `uq_origin` keeps it to one job per trigger. The audit's `job.create` row has the actor `followup:<trigger job ID>`.
- **Rows that give no job** are closed with a short reason and never retried: no task can be chosen ("2 active tasks with the built-in action wua.scan fit this device and none of them ran its last scan", "no active task … runs on this device's OS"), the task would need an approval or isn't read-only, the device isn't active, or the creation is refused (the refusal code and text). A database error leaves the rows open for the next tick. States: `open`, `created` (`scan_job` is the new job), `covered` (`scan_job` is the covering scan's job when the database has it), `skipped`.
- **The option** "Scan a device after an update install": `server_options.scan_after_install`, `1`/`0`, default on, changed through `patchstate.SetScanAfterInstall` with an `option.set` audit row (old and new value). While it is off nothing is recorded, and rows recorded before are closed as skipped ("scan after install was turned off").
- **In the GUI.** The install's (or restart's) job page has a line: "Followed by the scan: *scan on host*" (linked), "A scan of the device will follow", or "No scan was created after this job: *reason*" (with a link to the covering scan when there is one). The follow-up scan's page and the job lists show "Part of: Follow-up of *install on host*" linked to the install, with "Scan after the update install" or "Scan after the restart", and "Created by: the server, after *install on host*". The option is a tick box on Groups and settings, under the scan-age form (permission `manage-devices`, CSRF token, no step-up, like that form).

## Database grants

The run-time account gets INSERT and the changing columns on the new tables (`mmp-server/internal/db/grants.go`); `device_missing` also DELETE; `scan_followups` (migration 0024) INSERT and UPDATE of `state`, `scan_job`, `note`, `closed_at`. Re-apply the grants after `mmp-server migrate` (`mmp-admin db grants`).

## The GUI

- **Updates** (sidebar, under Devices, with the number of devices whose status isn't "up to date"; permission `run`). `GET /updates` has two views. *By device* (default) lists every active device with its status phrase and reason line ("First 100 of 214 listed", "Last scan 5 days ago", "Installed since the scan – scan again"), the Critical security, Security and Non-security counts, restart, last scan and source. A dash means a number doesn't apply (no critical class on Linux, no scan yet), "unknown" means the package manager can't tell security updates apart, and a plus sign (`100+`) means the scan listed only part of its updates and didn't say how many more there are. *By update* (`?view=update`) lists each distinct missing update with its severity, kind, classification (Windows), the devices missing it and whether it needs a restart; devices whose newest scan is too old are left out, with a note, and at most 500 rows are shown. Filter chips (`?f=`: critical, security, restart, old, never, unknown, uptodate; the update view has critical, security, restart) and a text filter (`?q=`; device, KB, package, source) work in both views; the update view also has a classification list (`?cls=` with a key; Linux packages are hidden while it is set). The device page's missing Windows updates show the classification, with the other category names (products) under the title.
- Each device row has a checkbox. "Install security updates on the N selected…" and "Scan the N selected" open the New job form (`/jobs/new?device=…&device=…&do=install|scan`) with those devices ticked. The task is preselected when exactly one active catalog task has the matching built-in action (`wua.scan`, `wua.install`, `pkg.list_updates`, `pkg.upgrade`) and covers every chosen device's OS; an install also fills in the parameter that limits it to security updates (`all_security=true`, `scope=security`) when the task has it. A mix of Windows and Linux devices preselects nothing and the form says so. The job is created and approved the normal way.
- The **device page** has two tabs. *Summary* is the former page with a short block (OS, update status, restart, last scan, inventory age) in place of the raw inventory, which is now in "Technical details". *Updates* (`?tab=updates`) shows the same facts with the update source, the missing updates (the first 25, the rest folded), the installed Windows updates with first seen, "Present at the first inventory" or the job that installed them, the OS changes, the repositories of a Linux device, and a 14-day chart of the missing updates per UTC day (an inline SVG with width and height attributes and a title and description as text alternative; a day without a scan has no bar).
- **Groups and settings** has the form "A scan is too old after (days)" (permission `manage-devices`, CSRF token; no step-up, like device tags). It takes 1 to 365 days (fractions allowed), stores seconds through `patchstate.SetOption` and so writes the `option.set` audit row. Below it is the tick box "Scan a device after an update install" (see "Scan after install").

Device host names, update titles, package names, KBs and repository URLs only pass through `html/template` escaping and are never put into attributes.

## The Overview and the patch alerts

**Overview** (`GET /`, shown to users with `run`, the permission of the Updates page) starts with the patch status of the active devices. It costs a fixed number of queries whatever the fleet size: the fleet (two), the 14 days (one) and the missing updates (one).

- **Tiles**, each a link to the Updates page with the matching filter: *Fully patched* ("x of N", status up to date, `?f=uptodate`), *Missing security updates* (missing critical plus missing security, with "k of them missing critical"; `?f=security`), *Restart pending* (devices whose inventory says a restart is pending, whatever else they miss, so the number is the one on the Restart pending chip; `?f=restart`), *Scan too old* (with the configured age; `?f=old`) and *Security status unknown* (`?f=unknown`). Devices that were never scanned are in no tile; a line under the tiles counts them and links to `?f=never`. Without active devices there is a sentence instead.
- **Devices missing security updates, last 14 days**: one bar per UTC day from `patchstate.Summary` (each device's newest scan on or before that day, if not too old), split into devices missing critical security updates and devices missing only security updates, drawn as an inline SVG like the device page's chart (size as attributes, colours as stylesheet classes, text alternative as title and description; the bar's title says the numbers). A day without a known scan has no bar; before the first scan there is a sentence and no chart.
- **Needs attention**: every device whose status isn't up to date, worst first in the order of the status precedence (never scanned, scan too old, missing critical, missing security, restart pending, unknown), more critical updates first within a status; at most 8 rows, each linking to the device's Updates tab, with the status, the counts and the time of the last scan (in the browser's time zone, UTC on hover). The rest is a count and the link "All devices and updates".
- **Most widespread missing updates**: the 5 security updates (a Windows update with a severity, a package the repositories mark as security) missing on the most devices, ties in the severity order of the Updates page. As in the Updates page's *By update* view, devices whose newest scan is too old aren't counted. Each title links to the *By update* view filtered to it.

The former counters (approvals, enrollments, open alerts, rollouts, devices per state), the client versions, the open alerts and the recent jobs follow under "Waiting for someone".

**Alerts.** The worker checks the fleet once a minute (`patchstate.Alerter`) and raises one alert per device when it enters a status:

| Kind | Severity | When |
| --- | --- | --- |
| `scan_too_old` | warning | the device's status is scan too old |
| `missing_critical` | critical | raised when the device's status becomes missing critical; stays open while its scan is too old and the stored scan still lists critical security updates |

The text names the host, the counts and the time of the newest scan (UTC), for example "WIN11-HOST: 9 critical security and 200 security updates missing (214 in all); last scan 2026-12-08 07:20 UTC"; it is shown in the Details column of the Alerts page and the numbers are in the alert's data. A device has at most one alert of a kind that isn't resolved, so nothing is raised again on later checks, and an acknowledged alert still counts. When the device leaves the status (or is no longer active) the alert is set to resolved; when it enters the status again a new alert is raised. One exception: a `missing_critical` alert closes only on evidence. When the device's scan merely goes stale (status scan too old while its stored scan still lists critical security updates), the alert stays open next to the new `scan_too_old` alert; a newer scan without critical security updates, or the device leaving the active fleet, resolves it. `object_ref` is `device:<id>@<unix time of the raise>` so that the unique key `(kind, object_ref)` allows a new alert per episode. No migration or new grant is needed: the run-time account already inserts alerts and changes their `state`. Alerts are stored and shown only; nothing is sent.

## Installed software

Step 4 of the patch status plan, the data side: which packages (Linux) and programs (Windows) each device has, since when, and what changed. Package `mmp-server/internal/software`, migration 0026. The GUI is described under "The GUI" below; it uses the read functions below.

### What the client sends

The installed software travels in the signed INVENTORY the executor already sends (every `collectors.inventory` interval, 6 hours by default; at the first start in a new boot; 30 seconds after a finished `wua.install`). There is no separate task.

| Section | Item | Cap | Source |
|---|---|---|---|
| `packages` (Linux) | `{name, version, arch}`, all required. name `[A-Za-z0-9][A-Za-z0-9+._~^-]{0,127}`, version `[A-Za-z0-9+._:~^-]{1,128}`, arch `[A-Za-z0-9_-]{1,32}` | 10,000 | `dpkg-query -W` (status `… installed`) on a dpkg system, else `rpm -qa`: version `[epoch:]version-release` (epoch left out when 0 or none), `gpg-pubkey` skipped, arch `(none)` sent as `none` |
| `programs` (Windows) | `{name, version?, publisher?, install_date?, source}`: texts without control characters, at most 256, 64 and 128 UTF-8 bytes; `install_date` `YYYYMMDD`; `source` `hklm` or `hklm_wow6432` | 5,000 | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` in the native view (`hklm`) and the 32-bit view, its WOW6432Node twin (`hklm_wow6432`); as Programs and Features: no entry without DisplayName, with `SystemComponent` = 1, or with `ParentKeyName` (an update of another entry) |

- `packages_truncated` / `programs_truncated` (booleans) go with their list and are only allowed next to it. True when the list was cut: at the cap, or below it by the client so that the signed INVENTORY stays within its 8 MiB envelope limit (the list is halved until it fits).
- Both sections are optional (`mmp-common/schema/software.go`, vectors in `ContractVectors`), so inventories of older clients, which send neither, stay valid. A list the client couldn't read, or one that came back empty, is left out rather than sent empty.
- Per-user installs (HKCU, `HKU\<sid>`) aren't read: the executor runs as LocalSystem. Neither are Store (AppX) apps.
- The client drops entries the schema wouldn't accept (a log line counts them), cleans program texts (control characters to spaces, trimmed, cut on a code point), keeps one entry per (name, source, version) or exact package, sorts (name, then arch or source, then version) and caps.
- The package query runs directly as a child process: no shell and no `systemd-run`, so the `${…}` format of `dpkg-query` needs no `$` escaping.
- **Upgrade order:** a server older than this change refuses an INVENTORY with `packages_truncated` or `programs_truncated` (unknown member). Update the server before the clients.

Size: a signed INVENTORY with 2,500 realistic packages is about 270 KB (3.2 % of the 8 MiB limit; `TestSoftwareInventorySize`). The worst cases at the caps are 3.2 MB (packages) and 4.9 MB (programs, every text of quote characters, each escaped to two bytes; 6.6 MB as base64), both under the limit.

### What is stored

- **`device_software`**: one row per (device, kind, name, arch, version) the device has had. kind is `pkg` or `program`; arch is the package architecture, or for a program its source. Installed now means `removed_at` NULL. `first_seen_at` is when the device first had the (name, arch) in any version: it is carried to the rows of later versions and kept across a removal and reinstall. `version_since` is when this version was (last) installed; `removed_at` when a later inventory no longer listed it, because another version replaced it or the software was removed. `baseline` marks rows of the device's first list. Programs also keep publisher and install date (updated in place, no history).
- **`device_software_state`**: per device and kind, the inventory last processed (seq, `seen_at` = its `collected_at`), `baseline_at`, whether that list was cut, and how many items it had.
- **`software_changes`** (append-only): one row per change, `installed` (to), `removed` (from), `upgraded`, `downgraded` or `changed` (from and to), with `seen_at` (the inventory that showed it), `prev_seen_at` (the one before) and the inventory seq. The change happened between the two.
- **`software_jobs`** (append-only): every finished `pkg.upgrade` (kind pkg) and `wua.install` (kind program), with the RESULT's `finished_at`, written in the RESULT's intake transaction.

### History rules

- **Baseline:** a device's first list of a kind writes rows with `baseline` = 1 and `first_seen_at` = that inventory's time, and **no** change rows. What was installed before MMP saw the device isn't reported as installed.
- After that, each list is compared with the stored rows per (name, arch). One version before and one after: `upgraded`, `downgraded` or `changed` (the versions compare equal, for example `1.01` and `1.1`), by `software.Compare`, dpkg's ordering (epoch, upstream, revision; `~` sorts first, digit runs as numbers). It is also used for rpm versions and dotted Windows versions. Otherwise each new version is `installed` and each version no longer listed is `removed`, so a new kernel next to old ones (rpm keeps several) is one `installed` and, when the oldest goes, one `removed`.
- A version the device had before comes back on its old row (reinstall, or a downgrade to it): `first_seen_at` is kept and `version_since` is the new time.
- The same name in two architectures (`libc6` amd64 and i386) or both registry views (a 32-bit and a 64-bit Visual C++ runtime) are separate entries.
- An inventory without the section (an older client, or a list the client couldn't read) changes nothing. Neither does one whose seq isn't above the one processed; a delta INVENTORY is merged onto the stored sections first, so a delta without the section changes nothing either.
- A cut list (`_truncated` true) adds and changes entries but never marks anything removed (what is missing may only have been cut).
- **Likely by:** a change is linked to the newest finished job of its device and kind (`pkg.upgrade` for packages, `wua.install` for programs) whose `finished_at` lies in (`prev_seen_at`, `seen_at`]. It is worked out when read, so it doesn't matter whether the RESULT or the INVENTORY arrives first. "Likely" because MMP only knows that the job ran in between, not what it changed: the OS, another tool or a user may have made the change.

Both times come from the device's clock (`collected_at`, `finished_at`), so they compare with each other without clock drift between device and server.

### Backfill

At start the worker runs `software.Backfill` once, after the patch status backfill, and logs `installed software backfill: N inventories, M jobs`. A device whose stored inventory has `packages` or `programs` but no `device_software_state` row gets its baseline from it. Every finished `pkg.upgrade` / `wua.install` RESULT missing from `software_jobs` is added. Both replay the intake functions, so a second run changes nothing. Old inventories aren't kept, so history starts at the backfilled inventory.

### Read functions (for the GUI)

All in `mmp-server/internal/software/read.go`. Each is a fixed number of indexed queries, with no query per row. Only active devices are read, except by `Device` and `History`, which read the device asked for in any state. Names, versions and publishers are device-reported text: escape them.

| Function | Returns |
|---|---|
| `Fleet(ctx, q, FleetFilter{Kind, Search}) ([]Title, error)` | each (kind, name) installed on any active device: device count, versions with device counts (newest first), a publisher, earliest first seen; pkg first, then by name. `Search` is a case-insensitive substring. |
| `Devices(ctx, q, kind, name) ([]Install, error)` | the active devices that have it, one row per installed arch and version, by hostname. |
| `Device(ctx, q, deviceID) (*DeviceSoftware, error)` | one device: its list states (`Lists`: kind, seen, baseline time, truncated, items; empty for an older client) and installed `Items`; `ErrNotFound` for an unknown device. |
| `History(ctx, q, deviceID, limit, before) ([]Change, error)` | one device's changes, newest first; `before` = an ID for paging. |
| `TitleHistory(ctx, q, kind, name, limit) ([]Change, error)` | one title's changes across the active devices, newest first. |
| `Recent(ctx, q, since, limit) ([]Change, error)` | changes seen at or after `since` (Unix seconds) on the active devices, newest first. |

`limit` ≤ 0 means 200, and it is capped at 1,000. A `Change` carries `LikelyJob` and `LikelyAction` ("" when no job is in the window).

### Retention

The history is kept for the server option `software_retention_s` (seconds in `server_options`, set in the GUI on "Groups and settings" under "Installed software" in days; default 180 days, range 30 days to 10 years; manage-devices permission; each change is an `option.set` audit row with the old and new value). `software.Prune(ctx, d, now, limit)` removes, with the cut at now minus the option:

- `software_changes` rows with `seen_at` before the cut;
- `device_software` rows of versions that are no longer installed (`removed_at` set) and were removed before the cut;
- `software_jobs` rows finished before the cut that no stored change needs: a job stays while it is inside the window (`prev_seen_at`, `seen_at`] of a change that is still stored, so a retained change keeps its "likely by" job however long the gap between its two inventories was, and while it is later than the device's newest processed inventory of that kind (the window of the device's next change starts there, however old that is).

What a device has installed now (`removed_at` NULL) is never removed, however old, nor is `device_software_state`; the `first_seen_at` of current rows stays because it is on the row. A version removed and pruned, whose name and architecture have no row left, is a new first sighting if it comes back. Rows of retired devices follow the same age rule.

The worker runs the prune every hour in the retention block, with the retention account (`db.retention_dsn`), at most 10,000 rows of each kind per call and repeating until a call removes less, and logs the counts. The retention account has DELETE on the three tables and SELECT on them, on `device_software_state` and on `server_options` (to read the option); it has no INSERT or UPDATE there. The run-time account still has no DELETE. Without `retention_dsn` nothing is pruned (the settings page says so); no migration was needed.

### Limits and what is not done

- Retention is described below ("Retention"). Without a retention account nothing is pruned, and a device that upgrades often accumulates one removed row per replaced version.
- No alerts and nothing on the Overview yet.
- Install date and publisher changes have no history.
- The run-time account gets INSERT on all four tables, UPDATE only on `device_software` (`removed_at`, `version_since`, `publisher`, `install_date`) and `device_software_state` (`inventory_seq`, `seen_at`, `baseline_at`, `truncated`, `items`), and no DELETE.


### The GUI

Everything needs the `run` permission, like Updates. **Software** (sidebar, under Operate) lists each title installed on an active device: devices, the newest versions with their device counts, and the earliest first seen, with kind chips (Windows programs, Linux packages) and a name search; 200 titles are listed and the rest is counted ("N more"). Under it are the changes of the last 7 days (the newest 50). A title opens `/software/title?kind=&name=`: the devices that have it, its versions, and its change history. A device's **Software** tab (`/devices/ID?tab=software`) lists what it has installed, with the time each version came and its change history; changes say "likely by" and link the job when a pkg.upgrade or wua.install finished between the two lists. Software that was in the device's first list shows "Already there when MMP first listed it" instead of an install time. A device that never sent a list (clients before 0.15.0-alpha.12) and a list cut by the client are said so on the page. Names, versions and publishers are escaped as text.

## needrestart and package jobs

On Debian and Ubuntu, apt runs needrestart after an upgrade. It restarts services whose processes still use a replaced library. The executor waits for the apt step through a `systemd-run` child that lives in `mmp-executor.service`'s cgroup, so an upgrade that replaces a library `systemd-run` links (libzstd, libssl, libmount, …) made needrestart restart the executor in the middle of the job: the job ended `interrupted` without a result although apt finished.

The client deb and rpm ship `/etc/needrestart/conf.d/mmp-client.conf` (`packaging/linux/mmp-needrestart.conf`; a deb conffile, rpm `%config(noreplace)`) with `$nrconf{override_rc}{qr(^mmp-)} = 0;`: needrestart never restarts the MMP units, and restarts other services as before. The MMP binaries are static (`CGO_ENABLED=0`), so a library update never leaves them running old code and they need no restart of their own. On hosts without needrestart (RHEL) the file is unused.

## Reports

Step 5 of the patch status plan: CSV files of the Updates and Software tables, and a printable patch report. Both are reads with the permission `run`, like the pages they come from; neither writes an audit row (the GUI audits changes, not reads).

### CSV export

Every file is UTF-8 with a byte order mark (Excel reads it as UTF-8), RFC 4180 quoting with CRLF line ends, times in UTC (ISO 8601), `Content-Type: text/csv; charset=utf-8` and `Content-Disposition: attachment; filename=mmp-<what>-<YYYYMMDD>.csv` (the date is today in the server's `time_zone`; a host name in the file name is cut to letters, digits, dot, dash and underscore). A file has every row that matches the filters, without the page's row limits (500 updates, 5 hosts per update, 200 titles). Names, titles, versions and publishers come from devices, so a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a single quote in front, which keeps a spreadsheet from running it as a formula.

| Route | Filters | Columns |
| --- | --- | --- |
| `/updates.csv` (by device) | `f`, `q` | host, OS, status, critical security, security, non-security, total, exact, last scan UTC, restart pending, device id |
| `/updates.csv?view=update` | `f`, `q`, `cls` | kind, kb or package, update id, title, classification, severity, severity group, needs restart, devices, hosts (all, separated by `; `) |
| `/devices/{id}/updates.csv` | | host, kind, kb or package, update id, title, severity, classification, size bytes, needs restart, installed version, available version, security |
| `/software.csv` | `kind`, `q` | kind, name, publisher, devices, versions (`version:devices; ...`), first seen UTC |
| `/devices/{id}/software.csv` | | host, kind, name, publisher, arch, version, installed UTC, first seen UTC, there before MMP listed it, install date reported |
| `/software/changes.csv` and `/devices/{id}/software/changes.csv` | `since` (a date, an RFC 3339 time or Unix seconds; default 7 days), `kind`, `q` | host, kind, name, arch, change, from, to, seen UTC, likely job, likely job action |

In the by-device file the counts are plain numbers; "exact" says whether they are lower bounds, and an empty cell means the number doesn't apply ("unknown" in security: the package manager can't tell). A changes file is cut at 100,000 rows; the response then carries `X-MMP-Export-Truncated: yes`. The pages have an "Export CSV" button (Updates, both views, with the current filters; the Software page; the device page's Updates and Software tabs) and a "Print report" link.

### The patch report

`GET /reports/patch` (sidebar: Follow up, Reports; `/reports` leads there) is one page with the sections of the patch summary mail and the same rules (`patchstate.TotalsOf`, `NeedsAttention`, `Widespread`, `notify.AlertSummary`, the same limits of 20 devices and 10 updates): the totals, the change since the start of the period, three trend charts, needs attention, the most widespread missing security updates, alerts (open, and raised in the period), the installed-software changes (counts and the newest 100) and a table of every active device. The header names the server (the GUI URL: the notification setting's, else the first admin origin), the time of generation in the server's time zone and in UTC, and the user who generated it. The period is `?days=7` (default), `30` or `90`; a period longer than the patch-status retention (`patch_retention_s`) is not offered, and a request for it gets the longest one that fits, with a note. The period starts at 00:00 UTC of the day that many days ago, so it is up to a day longer than the mail's.

The charts are server-rendered SVG like the Overview's (sizes as attributes, colours as stylesheet classes, title and description as text alternative) and each has its numbers in a table under it (a closed `details`): devices missing critical and other security updates per UTC day, from `patch_daily` (`patchstate.SummaryOfDays`: each device's newest scan on or before the day, if not too old); devices with a scan and no critical or security update missing (so a device waiting for a restart counts as patched here, unlike the "Fully patched" tile, which needs the status up to date; the restart history isn't stored); and software changes per day (installed, upgraded or changed, removed), from `software_changes` (`software.DayCounts`), which is only as long as the installed-software retention. A day without a known scan has no bar; with no bars at all the chart says so.

Printing is the browser's: the "Print" button (`static/mmp.js`, `window.print()`) opens the print dialog, and "save as PDF" there makes a file. The stylesheet's `@media print` rules hide the header, sidebar, footer and buttons, print black on white, start the software and device tables on a new page, repeat table headers on every page, keep rows and sections together and keep the chart colours. Times in the report are written by the server, so a printed copy doesn't depend on the reader's browser time zone.
