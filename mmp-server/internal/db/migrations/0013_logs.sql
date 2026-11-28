-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 10 B: log collection (LLD Server 4.4, 5.6, 3.6; Common 5.13, R129, R147).
-- log_batches is the identity of every stored LOGBATCH (device_id, seq; digest for duplicates). log_entries are its
-- entries, searchable by device, time, level, source and text. Retention deletes in batches after raising
-- devices.log_retired_seq to the highest pruned seq (R147); daily partitions come later (N285).
CREATE TABLE log_batches (
  device_id     CHAR(36)    NOT NULL,
  seq           BIGINT      NOT NULL,
  digest        CHAR(71)    NOT NULL,
  filter_set    CHAR(71)    NOT NULL,
  entries       INT         NOT NULL,
  dropped_count BIGINT      NOT NULL,
  dropped       BIGINT      NOT NULL,
  received_at   DATETIME(6) NOT NULL,
  PRIMARY KEY (device_id, seq),
  KEY ix_log_batches_received (received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE log_entries (
  entry_id  BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  device_id CHAR(36)     NOT NULL,
  batch_seq BIGINT       NOT NULL,
  ts        BIGINT       NOT NULL,
  source    VARCHAR(255) NOT NULL,
  level     VARCHAR(10)  NOT NULL,
  message   MEDIUMTEXT   NOT NULL,
  fields    JSON         NOT NULL,
  KEY ix_log_device_ts (device_id, ts),
  KEY ix_log_level_ts (level, ts),
  KEY ix_log_batch (device_id, batch_seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE devices ADD COLUMN log_retired_seq BIGINT NOT NULL DEFAULT 0;
