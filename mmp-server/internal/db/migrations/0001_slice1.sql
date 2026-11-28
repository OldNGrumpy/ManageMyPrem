-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 1 schema: the tables of LLD Server 4 that one signed script job needs, end to end. Only key columns, as in
-- the LLD, plus the few this slice reads (marked). IDs CHAR(36), digests CHAR(71), envelopes MEDIUMBLOB (exact bytes),
-- Unix seconds as BIGINT, DB-internal times DATETIME(6). Identifier columns use utf8mb4_bin (byte-wise compare).
-- Partitioning (status_reports, audit_log) comes with retention (slice 7).

CREATE TABLE trust_objects (
  digest         CHAR(71)     CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY,
  type           VARCHAR(16)  CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  version        BIGINT       NOT NULL,
  envelope       MEDIUMBLOB   NOT NULL,
  imported_by    VARCHAR(255) NOT NULL,
  imported_at    DATETIME(6)  NOT NULL,
  policy_version BIGINT       NULL,
  UNIQUE KEY uq_type_version (type, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE catalog_items (
  digest           CHAR(71)    NOT NULL PRIMARY KEY,
  kind             VARCHAR(16) NOT NULL,
  item_id          VARCHAR(64) NOT NULL,
  version          VARCHAR(255) NOT NULL,
  effective_risk   VARCHAR(16) NOT NULL,
  envelope         MEDIUMBLOB  NOT NULL,
  first_generation BIGINT      NULL,
  UNIQUE KEY uq_item_version (item_id, version),
  KEY ix_item (item_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE catalog_active (
  generation BIGINT   NOT NULL,
  digest     CHAR(71) NOT NULL,
  PRIMARY KEY (generation, digest),
  CONSTRAINT fk_active_item FOREIGN KEY (digest) REFERENCES catalog_items (digest)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Union of all revocations. Filled from slice 5 (REVOCATION import); read by job creation already.
CREATE TABLE revoked (
  kind           VARCHAR(32)  NOT NULL,
  ref            VARCHAR(255) NOT NULL,
  revocation_seq BIGINT       NOT NULL,
  PRIMARY KEY (kind, ref)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE devices (
  device_id         CHAR(36)     NOT NULL PRIMARY KEY,
  state             VARCHAR(16)  NOT NULL,
  classes           JSON         NULL,
  record_version    BIGINT       NOT NULL DEFAULT 0,
  executor_key_id   VARCHAR(64)  NOT NULL,
  executor_alg      VARCHAR(16)  NOT NULL, -- slice 1: the key's registered alg (D3), next to executor_pub
  executor_pub      VARCHAR(255) NOT NULL,
  os_family         VARCHAR(32)  NOT NULL,
  hostname_reported VARCHAR(255) NULL,
  last_seen_at      DATETIME(6)  NULL,
  drift_s           BIGINT       NULL,
  held              JSON         NULL,
  isolation_reasons JSON         NULL,
  key_storage       VARCHAR(16)  NULL,
  protocol          INT          NULL,
  client_version    VARCHAR(64)  NULL,
  boot_id           VARCHAR(255) NULL,
  boot_changed_at   DATETIME(6)  NULL,
  seq_status        BIGINT       NOT NULL DEFAULT 0,
  seq_inventory     BIGINT       NOT NULL DEFAULT 0,
  seq_logbatch      BIGINT       NOT NULL DEFAULT 0,
  seq_health        BIGINT       NOT NULL DEFAULT 0,
  UNIQUE KEY uq_executor_key (executor_key_id),
  KEY ix_state_seen (state, last_seen_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE device_records (
  device_id      CHAR(36)   NOT NULL,
  record_version BIGINT     NOT NULL,
  digest         CHAR(71)   NOT NULL,
  envelope       MEDIUMBLOB NOT NULL,
  PRIMARY KEY (device_id, record_version),
  UNIQUE KEY uq_digest (digest)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE device_certs (
  serial        VARCHAR(64) NOT NULL PRIMARY KEY, -- lowercase hex
  device_id     CHAR(36)    NOT NULL,
  spki_sha256   CHAR(71)    NOT NULL,
  state         VARCHAR(16) NOT NULL,             -- active / pending / revoked (D22)
  issued_at     DATETIME(6) NOT NULL,
  not_after     DATETIME(6) NOT NULL,
  first_used_at DATETIME(6) NULL,
  revoked_at    DATETIME(6) NULL,
  source        VARCHAR(16) NOT NULL,             -- enroll / renew / recovery; slice 1 dev enrollment: enroll
  KEY ix_device_state (device_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE jobs (
  job_id            CHAR(36)     NOT NULL PRIMARY KEY,
  device_id         CHAR(36)     NOT NULL,
  task_digest       CHAR(71)     NOT NULL,
  params            JSON         NOT NULL,
  mode              VARCHAR(16)  NOT NULL,
  batch_id          CHAR(36)     NULL,
  standing_id       CHAR(36)     NULL,
  not_before        BIGINT       NOT NULL,
  not_after         BIGINT       NOT NULL,
  timeout_s         BIGINT       NOT NULL,          -- slice 1: the task's timeout_s, for the lost sweep (R237)
  state             VARCHAR(20)  NOT NULL,
  digest            CHAR(71)     NOT NULL,
  envelope          MEDIUMBLOB   NOT NULL,
  origin            VARCHAR(16)  NOT NULL,
  origin_ref        VARCHAR(255) NOT NULL,
  created_by        VARCHAR(255) NOT NULL,
  created_at        DATETIME(6)  NOT NULL,
  leader_epoch      BIGINT       NULL,
  last_delivered_at BIGINT       NULL,
  delivery_count    INT          NOT NULL DEFAULT 0,
  refusal_code      VARCHAR(64)  NULL,
  UNIQUE KEY uq_digest (digest),
  UNIQUE KEY uq_origin (origin, origin_ref, device_id),
  KEY ix_device_state (device_id, state, not_before)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE job_results (
  job_id           CHAR(36)    NOT NULL,
  run_id           CHAR(36)    NOT NULL,
  state            VARCHAR(16) NOT NULL,
  device_id        CHAR(36)    NOT NULL,
  refusal_code     VARCHAR(64) NULL,
  exit_code        BIGINT      NULL,
  structured_valid TINYINT(1)  NULL,
  received_at      DATETIME(6) NOT NULL,
  envelope         MEDIUMBLOB  NOT NULL,
  PRIMARY KEY (job_id, run_id, state),
  KEY ix_device_received (device_id, received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE results_quarantine (
  job_id      CHAR(36)    NOT NULL,
  run_id      CHAR(36)    NOT NULL,
  state       VARCHAR(16) NOT NULL,
  device_id   CHAR(36)    NOT NULL,
  reason      VARCHAR(16) NOT NULL,  -- recovery / job_mismatch
  received_at DATETIME(6) NOT NULL,
  envelope    MEDIUMBLOB  NOT NULL,
  PRIMARY KEY (job_id, run_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE status_reports (
  received_at   DATETIME(6)  NOT NULL,
  device_id     CHAR(36)     NOT NULL,
  seq           BIGINT       NOT NULL,
  executor_time BIGINT       NOT NULL,
  boot_id       VARCHAR(255) NOT NULL,
  boot_time     BIGINT       NOT NULL,
  drift_s       BIGINT       NULL,
  warnings      JSON         NOT NULL,
  envelope      MEDIUMBLOB   NOT NULL,
  PRIMARY KEY (received_at, device_id, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE change_log (
  seq        BIGINT      NOT NULL AUTO_INCREMENT PRIMARY KEY,
  scope      VARCHAR(8)  NOT NULL,  -- global / device
  device_id  CHAR(36)    NULL,
  kind       VARCHAR(32) NOT NULL,
  created_at DATETIME(6) NOT NULL,
  KEY ix_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE longpoll_sessions (
  device_id  CHAR(36)    NOT NULL PRIMARY KEY,
  node_id    VARCHAR(64) NOT NULL,
  session_id CHAR(36)    NOT NULL,
  started_at DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE audit_log (
  seq        BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  ts         DATETIME(6)  NOT NULL,
  actor      VARCHAR(255) NOT NULL,
  action     VARCHAR(64)  NOT NULL,
  object_ref VARCHAR(255) NOT NULL,
  data       JSON         NOT NULL,
  prev_hash  CHAR(64)     NOT NULL,
  hash       CHAR(64)     NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
