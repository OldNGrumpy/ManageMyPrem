-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- N145 (20 Nov): JOBs a device refused at intake authentication, reported in its STATUS.intake_rejected.
-- A STATUS repeats each entry for 24 h; this table makes the server act on an entry once.
CREATE TABLE intake_rejections (
  device_id  CHAR(36)    NOT NULL,
  digest     CHAR(71)    NOT NULL,
  code       VARCHAR(64) NOT NULL,
  at         BIGINT      NOT NULL,
  job_id     CHAR(36)    NULL,     -- the device's job whose jobs.digest matched, if any
  first_seen DATETIME(6) NOT NULL,
  PRIMARY KEY (device_id, digest)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Alerts (LLD Server 10), the part slice 1 needs: one row per (kind, object_ref), so an alert is raised once per
-- object. Lifecycle, routing and notification come with slice 7.
CREATE TABLE alerts (
  alert_id   BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  kind       VARCHAR(64)  NOT NULL,
  severity   VARCHAR(16)  NOT NULL,
  device_id  CHAR(36)     NULL,
  object_ref VARCHAR(255) NOT NULL,
  data       JSON         NOT NULL,
  state      VARCHAR(16)  NOT NULL DEFAULT 'open',
  created_at DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_kind_ref (kind, object_ref)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
