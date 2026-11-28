-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 10 C: restore recovery (LLD Server 11.4, Common 10.4, D16, D19, D29, N247).
-- recovery_state: one row; active while the restored DB is reconciled (mmp-admin restore ... recovery finish).
-- recovery_objects: every envelope devices uploaded with POST /v1/held-objects, by digest (the first uploader is
-- kept as imported_by device:<id>, HLD R197); state pending, stored, superseded (the DB already holds this version or a
-- newer one), refused (retried at every reconcile pass) or evidence (a checkpoint part that still fails at finish).
-- recovery_devices: when each device uploaded its held-object set.
CREATE TABLE recovery_state (
  id          TINYINT      NOT NULL PRIMARY KEY,
  active      BOOLEAN      NOT NULL,
  started_at  DATETIME(6)  NOT NULL,
  started_by  VARCHAR(255) NOT NULL,
  note        TEXT         NULL,
  finished_at DATETIME(6)  NULL,
  finished_by VARCHAR(255) NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE recovery_objects (
  digest      CHAR(71)     NOT NULL PRIMARY KEY,
  type        VARCHAR(32)  NOT NULL,
  version     BIGINT       NOT NULL,
  part        INT          NOT NULL DEFAULT 0,
  checkpoint  BOOLEAN      NOT NULL DEFAULT FALSE,
  device_id   CHAR(36)     NOT NULL,
  envelope    MEDIUMBLOB   NOT NULL,
  state       VARCHAR(16)  NOT NULL,
  error       TEXT         NULL,
  received_at DATETIME(6)  NOT NULL,
  updated_at  DATETIME(6)  NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE recovery_devices (
  device_id   CHAR(36)    NOT NULL PRIMARY KEY,
  uploaded_at DATETIME(6) NOT NULL,
  objects     INT         NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
