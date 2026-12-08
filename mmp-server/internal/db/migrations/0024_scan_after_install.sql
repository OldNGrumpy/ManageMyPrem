-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Scan after install (docs/patch-status.md): one row per trigger job, written in the intake transaction of the
-- RESULT that triggers it (a wua.install or pkg.upgrade that ran, or a system.reboot that finished while the stored
-- scan is marked changed_since). The worker turns open rows into one read-only scan job per device (origin
-- followup, origin_ref followup:<trigger_job>) and closes them: created (scan_job is the new job), covered (a scan
-- after the trigger is already stored or ran; scan_job is that scan's job when known) or skipped (no job; note says
-- why). The primary key keeps it to one row, and so at most one scan, per trigger job.
CREATE TABLE scan_followups (
  trigger_job CHAR(36)     NOT NULL PRIMARY KEY,
  device_id   CHAR(36)     NOT NULL,
  action      VARCHAR(32)  NOT NULL,              -- the trigger's built-in action
  kind        VARCHAR(8)   NOT NULL,              -- wua / pkg: which scan
  trigger_at  BIGINT       NOT NULL,              -- the trigger RESULT's finished_at
  created_at  DATETIME(6)  NOT NULL,
  state       VARCHAR(8)   NOT NULL DEFAULT 'open', -- open / created / covered / skipped
  scan_job    CHAR(36)     NULL,
  note        VARCHAR(255) NULL,
  closed_at   DATETIME(6)  NULL,
  KEY ix_state_device (state, device_id),
  KEY ix_scan_job (scan_job)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
