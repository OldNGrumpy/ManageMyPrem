# Standing approval expiry and renewal

A standing approval has a `valid_until` (at most 90 days after its `valid_from`: a rule of the signed contract, `standing.MaxValidity` in mmp-common, that every client checks; the renewal never needs it raised). A schedule or rollout that runs under it creates no jobs once it has ended. This feature warns before that happens, makes the replacement with one action, and moves the schedules and rollouts to the replacement once approvers have signed it, with no gap.

## Alerts

The worker checks once a minute (`internal/standingwatch`). One alert per standing approval and kind; the alerts are mailed by the notifications like all others (`docs/notifications.md`), and each kind can be ticked in a recipient's kind filter.

| Kind | Severity | Raised when | Resolved when |
|---|---|---|---|
| `standing_expiring` | warning | the approval is active and ends within `standing_warn_days` and has no signed renewal | a signed renewal exists (also one that is not valid yet, see Renew), it is revoked, it has ended, or the window no longer reaches it |
| `standing_expired` | high | the approval has ended while an enabled schedule, or an active or paused rollout, still uses it | nothing uses it any more (the hand-over moved them, someone pointed them elsewhere), or it is revoked |
| `standing_handover_blocked` | high | a renewal is active but doesn't cover a schedule or rollout of the old approval, so it stays where it is | the schedule or rollout leaves the old approval (someone changed it), or the renewal is revoked |

The text names the purpose, the end (UTC), the schedules and rollouts that use the approval, and the renewal: none yet (`mmp-admin standing renew ID`), pending signature (`mmp-approve approve ID`) or active. The text is written when the alert is raised; the standing approval's page shows the state now. The unique key is `(kind, object_ref)` with the standing ID as `object_ref` (the schedule or rollout, and the renewal, for the blocked alert), so an approval raises each alert once. If an alert was resolved and its condition comes back (an active renewal is revoked), the same alert is opened again and mailed again.

**Option** `standing_warn_days` (server option, default 7, 1 to 60): on the Standing approvals page for `manage-devices`, and audited as `option.set` with the old and new value. A stored value out of range means the default.

## Renew

`mmp-admin standing renew [--days N] ID`, or **Renew** on the approval's page (`POST /standing/{id}/renew`, field `days` optional: the length of the renewal). It makes a new **pending** standing approval for approvers to sign:

- the same tasks (with versions and parameter limits), devices, classes, windows and quota;
- purpose `<old purpose> (renewal of <first 8 characters of the old ID>)`; the suffix of an earlier renewal is replaced, not repeated;
- **the full length of the original**, always: `valid_from` = the later of now and 24 hours before the old `valid_until` (the fixed overlap, so the hand-over happens before the old approval ends), and `valid_until` = `valid_from` + the old length (`valid_until − valid_from`), or + `days` days when `days` is given (1 to 90; the old length is itself at most 90 days, so the contract's maximum is never exceeded and nothing is cut). An approval that has already ended renews from now. For an approval shorter than 48 hours the overlap is half its length, so the renewal still ends later than the old one. `standingstore.RenewDates` is the rule; the GUI shows the resulting dates in the Renew form, and the CLI prints them;
- the link `renews` → the old ID (`standing_approvals.renews`, migration 0030). The link is the server's, not part of the signed payload.

It is refused for an approval that isn't signed yet or is revoked (also by an imported REVOCATION), and when the approval already has a renewal that isn't revoked (revoke that one first). Audited `standing.renew` (the actor, the old ID, the digest, the dates); a renewal is not also audited as `standing.create`.

In the GUI the route needs `manage-devices` and a **step-up** (a sign-in within 5 minutes; the form is kept and finished from `/resume`), and the CSRF token. The GUI has no form to create a standing approval (`mmp-admin standing create` does), so Renew uses the permission that guards the other server-wide settings. Signing is unchanged: `mmp-approve approve <id>`, or the Approvals page where the POLICY allows browser approvals (the page links to it for users who can approve). The old approval's page shows "Renewal pending signature: <id>" with the command.

A renewal starts before the old approval ends, so once it is signed it is **signed, starts <date>** (on the approval's page, the list and `mmp-admin standing list|show`) until its `valid_from`. A signed renewal counts as renewed at once: the old approval raises no `standing_expiring`, and no `standing_expired` either, because the renewal is valid before the old one ends and the hand-over moves what uses it by then (the alerts of an approval that was already open are resolved on the next pass). Only a renewal that is still pending signature leaves the alerts open.

## Hand-over

When a renewal is **active** (signed to the threshold, not revoked) and its `valid_from` ≤ now ≤ `valid_until` (it waits for `valid_from`: the hand-over is never early), the worker moves every schedule that uses the approval it renews, and every active or paused rollout with authorization `standing` that uses it, to the renewal:

- Schedules are checked with `scheduler.CheckStanding` against the renewal (task version and parameters, every planned device, the windows, the daily quota against the schedule's frequency). Rollouts are checked for the task version, the parameter limits and each rollout device.
- Moved: `schedules.standing_id` (`rollouts.standing_id`) is set to the renewal, audited `schedule.standing_moved` (`rollout.standing_moved`) with the actor `server` and `old`, `new` and the name. Once: after the move nothing refers to the old approval.
- Not covered: nothing moves and `standing_handover_blocked` says why.
- A renewal made while the old approval is revoked does not move anything: the revoke was a decision.
- Jobs already created stay under the old approval, and the old approval keeps its quota usage. Its page says "Replaced by <renewal>".
- Disabled schedules are moved too, so enabling one later doesn't find a dead approval.

## GUI

- **Standing approvals** list: an Expires column; an approval inside the warning window and without a signed renewal is marked with a warning pill; "Renewal pending", "Renewal signed, starts <date>", "Renewal active", "Replaced by" and "Renews" notes; the `standing_warn_days` form.
- The approval's page: the expiry or renewal banner, the Renew form, "Replaced by".
- **Overview**, Waiting for someone: "N standing approvals expire within X days" (links to the active ones).
- Alerts page: the new kinds, with the text above.

## Code

`internal/standingstore/renew.go` (`Renew`, `Successor`), `internal/standingwatch` (option, alerts, hand-over), `cmd/mmp-admin/standing.go`, `internal/gui/pages_standing.go` and the templates `standing.html`, `standinglist.html`. Grants: `standing_approvals` inserts `renews` with the row; `rollouts.standing_id` is a new updatable column (`internal/db/grants.go`). Tests (the date rule: `TestRenewDates`, `TestRenewDatesRule`; a signed renewal that isn't valid yet: `TestHandOverWaitsForValidFrom`, `TestStandingRenewalSignedNotYetValid`): `internal/standingwatch/watch_test.go`, `cmd/mmp-admin/standing_test.go`, `internal/gui/standing_renew_test.go`, and `TestBrowser` (screenshots 10c to 10h).
