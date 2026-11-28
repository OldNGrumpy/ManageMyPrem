-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- N296: job and batch cancel (LLD Server 7.7, Common 5.12). An undelivered job becomes cancelled at once; a
-- delivered or queued job gets a CANCEL envelope signed with the job key and waits in cancel_pending for the
-- executor's RESULT (cancelled, or its own final RESULT when it had already started: "cancel came too late", R148).
-- cancels: one CANCEL per device and cancel request, sent with /v1/work while any of its jobs is cancel_pending
-- (again after the re-delivery interval, like a job). jobs.cancel_id links a job to the CANCEL that names it.
CREATE TABLE cancels (
  cancel_id    CHAR(36)     NOT NULL PRIMARY KEY,
  device_id    CHAR(36)     NOT NULL,
  digest       CHAR(71)     NOT NULL,
  envelope     MEDIUMBLOB   NOT NULL,
  created_by   VARCHAR(255) NOT NULL,
  reason       TEXT         NULL,
  created_at   DATETIME(6)  NOT NULL,
  last_sent_at BIGINT       NULL,
  KEY ix_cancels_device (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE jobs ADD COLUMN cancel_id CHAR(36) NULL;
ALTER TABLE jobs ADD COLUMN cancel_requested_by VARCHAR(255) NULL;
