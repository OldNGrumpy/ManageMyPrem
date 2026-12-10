-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- The scheduled patch-summary e-mail (docs/notifications.md "Patch summary"). The schedule itself is in server_options
-- (summary_schedule, summary_weekday, summary_hour, summary_tz); here only who gets it and the last slot sent.

-- Per recipient: 1 = gets the patch summary. Off by default; the alert filters (min_severity, kinds) don't apply to it.
ALTER TABLE notify_recipients ADD COLUMN summary TINYINT(1) NOT NULL DEFAULT 0;

-- The worker's mark for the summary (notify_state row 'summary'): the scheduled slot (UTC) it last queued mails for, so
-- a slot is sent once however often the worker restarts.
ALTER TABLE notify_state ADD COLUMN last_slot DATETIME(6) NULL;
