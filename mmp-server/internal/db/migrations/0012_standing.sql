-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 10: standing approvals (LLD Server 4.3, 7.6) and schedules (9.1).
--
-- standing_approvals: a draft (state pending) is signed by approvers through mmp-approve; envelope holds the
-- STANDING_APPROVAL with every valid WebAuthn entry collected so far, and the state becomes active once the threshold
-- of Common 4.3 is met (1 approver, 2 distinct approvers in hardened mode). revoked: marked by an admin so no new
-- jobs are created (7.6); devices refuse it once a REVOCATION kind standing_id is signed with mmp-sign. The usage of
-- 7.6 is counted from jobs (standing_id, device_id, UTC day of not_before), never below the executor's count.
CREATE TABLE standing_approvals (
  standing_id  CHAR(36)     NOT NULL PRIMARY KEY,
  digest       CHAR(71)     NOT NULL,
  envelope     MEDIUMBLOB   NOT NULL,
  state        VARCHAR(16)  NOT NULL,
  valid_from   BIGINT       NOT NULL,
  valid_until  BIGINT       NOT NULL,
  purpose      VARCHAR(255) NOT NULL,
  approvers    JSON         NOT NULL,
  created_by   VARCHAR(255) NOT NULL,
  created_at   DATETIME(6)  NOT NULL,
  activated_at DATETIME(6)  NULL,
  revoked_by   VARCHAR(255) NULL,
  revoked_at   DATETIME(6)  NULL,
  UNIQUE KEY uq_standing_digest (digest)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE INDEX ix_jobs_standing ON jobs (standing_id, device_id, not_before);

-- schedules (9.1): a task with parameters for the devices a rule selects (like a static group's rule), on an RFC 5545
-- RRULE subset (FREQ=DAILY|WEEKLY|MONTHLY, BYDAY, BYHOUR, BYMINUTE) in the time zone tz. Every 5 min the scheduler
-- creates one job per occurrence and device inside the device's max_advance_s horizon, origin schedule with
-- origin_ref schedule:<id>:<occurrence> (uq_origin keeps it to one). With standing_id the jobs run under that
-- standing approval; without it a change/privileged task's jobs wait for approval. window_id, when set: the job
-- runs from the occurrence to the end of that maintenance window.
CREATE TABLE schedules (
  schedule_id CHAR(36)     NOT NULL PRIMARY KEY,
  name        VARCHAR(64)  NOT NULL,
  task_digest CHAR(71)     NOT NULL,
  params      JSON         NOT NULL,
  rule        JSON         NOT NULL,
  rrule       VARCHAR(255) NOT NULL,
  tz          VARCHAR(64)  NOT NULL,
  window_id   VARCHAR(64)  NULL,
  validity_s  BIGINT       NOT NULL,
  standing_id CHAR(36)     NULL,
  enabled     BOOLEAN      NOT NULL DEFAULT TRUE,
  last_error  TEXT         NULL,
  created_by  VARCHAR(255) NOT NULL,
  created_at  DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_schedule_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- 9.2: a rollout may run under a standing approval (auth_mode standing), so no ring needs a click.
ALTER TABLE rollouts ADD COLUMN standing_id CHAR(36) NULL AFTER auth_mode;
