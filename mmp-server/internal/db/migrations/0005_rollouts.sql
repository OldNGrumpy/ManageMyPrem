-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 4: the rollout engine (LLD Server 9.2) and the minimum of HEALTH and INVENTORY intake its health gate needs
-- (5.6, 4.3; R164, R165). Times the gate compares are BIGINT Unix seconds, as in jobs.

-- Admin tags on devices; the rollout engine reads `canary` (9.2 ring 0). Groups come later.
CREATE TABLE device_tags (
  device_id CHAR(36)    NOT NULL,
  tag       VARCHAR(64) NOT NULL,
  PRIMARY KEY (device_id, tag)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The newest accepted HEALTH per device (4.3, R164). health_metrics (every sample) comes with slice 6.
CREATE TABLE health_latest (
  device_id    CHAR(36)     NOT NULL PRIMARY KEY,
  seq          BIGINT       NOT NULL,
  collected_at BIGINT       NOT NULL,
  boot_id      VARCHAR(255) NOT NULL,
  boot_time    BIGINT       NOT NULL,
  services     JSON         NOT NULL,
  received_at  DATETIME(6)  NOT NULL,
  envelope     MEDIUMBLOB   NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The current INVENTORY per device, and the digests of accepted ones for the duplicate rule (Common 5.13).
CREATE TABLE inventory_latest (
  device_id    CHAR(36)     NOT NULL PRIMARY KEY,
  seq          BIGINT       NOT NULL,
  collected_at BIGINT       NOT NULL,
  boot_id      VARCHAR(255) NOT NULL,
  boot_time    BIGINT       NOT NULL,
  sections     JSON         NOT NULL,
  received_at  DATETIME(6)  NOT NULL,
  envelope     LONGBLOB     NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE inventory_seen (
  device_id CHAR(36) NOT NULL,
  seq       BIGINT   NOT NULL,
  digest    CHAR(71) NOT NULL,
  PRIMARY KEY (device_id, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- 9.2: a rollout is a target set, a task with parameters, a policy and an authorization.
CREATE TABLE rollouts (
  rollout_id    CHAR(36)     NOT NULL PRIMARY KEY,
  name          VARCHAR(255) NOT NULL,
  task_digest   CHAR(71)     NOT NULL,
  params        JSON         NOT NULL,
  policy        JSON         NOT NULL,
  auth_mode     VARCHAR(16)  NOT NULL,   -- batch (one batch approval per ring) / none
  state         VARCHAR(16)  NOT NULL,   -- active / paused / stopped / completed / aborted
  current_ring  INT          NOT NULL DEFAULT 0,
  last_error    TEXT         NULL,
  created_by    VARCHAR(255) NOT NULL,
  created_at    DATETIME(6)  NOT NULL,
  updated_at    DATETIME(6)  NOT NULL,
  KEY ix_state (state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE rollout_rings (
  rollout_id      CHAR(36)    NOT NULL,
  ring            INT         NOT NULL,
  state           VARCHAR(20) NOT NULL,  -- planned / awaiting_approval / active / passed / stopped / skipped
  batch_id        CHAR(36)    NULL,
  started_at      BIGINT      NULL,      -- first ring job past awaiting_approval
  wait_ends_at    BIGINT      NULL,
  end_evaluated   BOOLEAN     NOT NULL DEFAULT FALSE,
  stop_overridden BOOLEAN     NOT NULL DEFAULT FALSE,
  PRIMARY KEY (rollout_id, ring)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE rollout_devices (
  rollout_id      CHAR(36)    NOT NULL,
  device_id       CHAR(36)    NOT NULL,
  ring            INT         NOT NULL,
  hash            CHAR(64)    NOT NULL,  -- SHA-256(rollout_id || device_id), hex
  job_id          CHAR(36)    NULL,
  class           VARCHAR(16) NOT NULL,  -- pending / passed / bad / excluded (R234)
  final           BOOLEAN     NOT NULL DEFAULT FALSE,
  reasons         JSON        NOT NULL,
  deadline        BIGINT      NULL,
  first_passed_at BIGINT      NULL,
  PRIMARY KEY (rollout_id, device_id),
  KEY ix_ring (rollout_id, ring),
  KEY ix_job (job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
