# GUI: names first, IDs second

Decided on 29 Nov 2026 from a mockup. This note says what the GUI does since then and where it lives in the code. No N-numbers are assigned yet.

## What changed

- **Frame.** A grouped sidebar (Operate, Approve, Set up, Follow up, Administration) replaces the row of links, with counts on Approvals, Enrollment and Alerts. The top bar has one search box (`GET /search`): devices, rollouts, schedules, standing approvals and tasks by name, jobs by label, and any of them by ID or the start of an ID. A whole ID with one hit goes straight to its page.
- **Names.** Lists lead with the task's name, the host name, the rollout or schedule name and the user's display name. An ID or digest is a short chip (start and end) with a Copy button; the whole value is in the tooltip. Detail pages collect IDs and digests in a "Technical details" box.
- **States** are shown as a phrase ("Needs approval", "Refused by the device") with a reason line under it. The stored state word is the tooltip. Common refusal codes get a sentence; the code is always shown with it.
- **Part of** replaces Origin: the rollout and ring, the schedule, or the batch.
- **Job page:** steps (created, approved, delivered, started, result), the updates of a `wua.*` result as a table, facts in a side panel.
- **Approvals:** one card per request with What, Where, When and Why, and a list of recent approvals. The review page is unchanged in substance: it shows the verified review text.
- **Times** are written by the server as `<time>` elements in UTC. `static/mmp.js` rewrites them to the browser's time zone; hovering or focusing one shows the UTC value with the word UTC in front. Without script the page shows UTC. A time field of a form is local time; the script sends its UTC value in `<name>_utc`. Schedules keep showing "When" and "Next" in the schedule's own time zone.

## Cancel where the request is, and the batch page (N382)

- A pending job or batch request can be cancelled on its card on the Approvals page ("Cancel this request instead") and on its review page, with an audited reason. Both use the existing `POST /jobs/{id}/cancel` and `POST /batches/{id}/cancel` (step-up, resumable) and go back to the Approvals page.
- A batch has a page, `GET /batches/{id}`: its label or generated name, task, requester, approvals, its jobs with their states, and the cancel of the whole batch. Creating a batch on the New job form lands there; "Part of" on a job, the approval card and search link to it.
- Where a page doesn't offer the cancel it says why: no `run` permission, no job key in this server process, a cancel already sent, or nothing left to cancel.

## The job label

`jobs.label` and `batches.label` (migration 0019): optional text of at most 120 characters, one line, set on the New job form (`jobs.Request.Label`, checked by `jobs.CleanLabel`).

- A job with a label is listed by it. Without one it is listed by its task and device, a batch by its task and device count, and a rollout's batch by the rollout name and ring.
- **The label is unsigned.** It is in no envelope: no device sees it, no approver's key covers it. It is stored in the server's database only, and in the `job.create` / `batch.create` audit rows.
- Wherever the GUI shows a label next to verified content (the job page, the Approvals page, the review page) it is marked "Label by <user> · not signed".
- **`mmp-approve` never shows the label.** `approvals.Request` and the request bundle don't carry it, and the admin API doesn't return it. Keep it that way: the workstation tool shows verified information only.

## Run again

A job that has ended (any terminal state) has a "Run again…" button on its page, and a batch whose jobs have all ended has one on the batch page, for users with the `run` permission. It is a link to the New job form, `GET /jobs/new?again=<job id>` or `?again_batch=<batch id>`, filled in from the stored job: task, devices, parameters, label and the "outside the maintenance windows" box. The server only proposes: nothing is created by the link, the user reviews the form and submits it, and the new job is created, approved and audited like any other. The start time, the validity and the standing approval are not carried over. The form is reached by the same permission as the job page, so the prefill shows nothing the page doesn't.

- The task is the job's exact version when it is still active; if not, the only active version of the same task ID, with a note ("the job ran version X; the form has the active version Y"); with none or several active, no task is selected and the form says why. A device that is no longer active isn't ticked and is named.
- Parameters are written in the params box's own `name=value` format (int and bool as text, a list comma-separated). Each line is read back with `jobs.ParseParams` and the task's specs before it is written, and kept only if it gives exactly the stored value; one that can't be written without changing it (a line break, a comma inside a list item, a trailing space, a name the new version doesn't have) is left out and named on the form, never altered silently.
- Devices and the task preset share the code of the `device=` and `do=` prefill of the Updates page (`jobNew`); `internal/gui/pages_again.go` holds the rest. An unknown or malformed ID gives the normal form with a plain note.

## Option forms

Each option on Groups and settings is a `.setting` block: the name as a `<label class="setting-name">` of the control, a `.setting-row` with the control (a number input is 6em wide), its unit word and the one Save button, then the help text in `.sub`. A tick box is a `label.check` on the row and is its own name. Blocks are separated by a thin line, and a Pruning-is-off `warnbox` sits inside the block it belongs to. `form.filters` stays for filter bars.

## Schedules: create and change

The Schedules page has a New schedule button, and a schedule's page has Edit, Disable or Enable, Plan jobs now and Delete. They do what `mmp-admin schedule put|delete|run` do, through the same `scheduler` package (`Create`, `Update`, `SetEnabled`, `Delete`, `RunNow`), so the checks and the audit rows are the same; the actor is the signed-in user (`user:<id>`).

- **Routes.** `GET|POST /schedules/new`, `GET|POST /schedules/{id}/edit`, `GET|POST /schedules/{id}/delete` (GET is the confirmation page; there is no script confirm), `POST /schedules/{id}/enable`, `/disable` and `/run`.
- **The form.** Name (unique, kept: an edit can't rename, because schedules are keyed by name); the task, from the active catalog, written as in New job; the devices, ticked as in New job, plus "every active device", tags and classes (a schedule is a rule, so devices that join a tag or class later are included); the parameters, one `name=value` per line, checked against the task's parameter spec; the recurrence; the time zone; the maintenance window; how long each job may wait to start; and the standing approval.
- **Recurrence.** Every day, every week on the ticked weekdays, every month on the first to fourth or the last weekday (2TU = the second Tuesday), each at an hour and minute, or a custom RRULE. The supported RRULE subset is the scheduler's (`FREQ=DAILY|WEEKLY|MONTHLY`, `BYDAY`, `BYHOUR`, `BYMINUTE`); a day of the month, INTERVAL, COUNT and UNTIL are not supported. The time zone is an IANA name (default: the browser's, else UTC). An existing schedule's RRULE is read back into the builder when it fits, else it opens as custom text.
- **Preview.** The Preview button (no script) shows the RRULE, `RRule.Describe()` in words, the next five occurrences in the schedule's time zone, the devices the rule matches now, and what happens about approval. It stores nothing and needs no step-up. Enter in a field runs Preview, not Save.
- **Approval.** A task that needs no approval on the chosen devices runs on time. A task that needs one (a change or privileged task where the baseline requires approval for it) and has **no standing approval**: the schedule is still saved; each run's job is created about `approval_max_age_s` before its start (D31) and waits on the Approvals page for an approver; if nobody signs before the job's validity ends, it expires and nothing runs. With a **standing approval** the jobs are ready at once, within the approval's quota and validity. The standing approval select offers the active ones with purpose, valid-until date and quota per device per day; the ones that don't cover the chosen task version, devices and parameters are marked, and a schedule that names one is refused (`scheduler.CheckStanding`). It also checks the quota against how often the schedule runs and the windows the approval allows.
- **Plan jobs now** runs the scheduler's planning for this one schedule: it creates the jobs of occurrences that are due or inside each device's advance horizon, and no extra run. A disabled schedule creates no jobs and can't be planned.
- **Permission and step-up.** The routes need `manage-devices` (a WebAuthn-level session, like Notifications and Enrollment), and the handler needs `run` for the task on every device the schedule matches now. Everything that changes something (create, change, enable, disable, delete, plan now) is a step-up action, as a job cancel is: a sign-in within 5 minutes, else the form is kept and finished from `/resume/{id}`. Users without both permissions see the schedules, but no buttons. A schedule is a standing instruction to create jobs, repeatedly and unattended, so it is held to more than `run` alone.
- **Audit.** `schedule.put` (create and change, with the RRULE, time zone, window, standing approval, rule and validity), `schedule.enable`, `schedule.disable`, `schedule.delete`, `schedule.run`; refused requests are `access.denied` as for other forms.
- `Put` now also refuses a device ID that isn't an active device, for `mmp-admin schedule put` too. The parameters are checked against the task's spec by the form (`scheduler.CheckParams`); `Put` still leaves that to each job's creation, as before.
- Code: `internal/gui/pages_schedules.go`, `templates/schedulenew.html`, `scheduledelete.html`; tests in `schedules_test.go`, and `TestBrowser` creates, changes and deletes a schedule (screenshots 09a to 09f).

## Where it is

- `internal/gui/names.go`: times, short IDs, state phrases, refusal texts, name lookups.
- `internal/gui/pages_names.go`: the job, approval, rollout, schedule, standing approval, alert, audit, catalog and search pages.
- `internal/gui/templates/base.html`: the frame and the shared `pill`, `id` and `jobtable` templates.
- Tests: `again_test.go` (Run again), `TestFlows` (label, search), `TestCleanLabel`, `TestCancelWhereTheRequestIs` (N382), and `TestBrowser` (local times, UTC on hover, ID chips, the label preview, search), which also takes the screenshots.

## Not done

- No `--label` in `mmp-admin job create`, and the admin API can't set a label.
- The audit log's filters still match the stored actor and object ID, not names.
- The lists show the newest 200 rows without paging, as before.
