-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Installed software, patch status step 4 (docs/patch-status.md "Installed software"): the packages (Linux) and
-- programs (Windows) each device's INVENTORY lists, with their history. Written in the intake transaction of the
-- INVENTORY (package software), or by its backfill from inventory_latest. Times are Unix seconds as in the signed
-- objects (the INVENTORY's collected_at, a RESULT's finished_at). No retention yet: rows are kept.

-- One row per (device, kind, name, arch, version) the device has had. kind: pkg (packages) or program (programs);
-- arch: the package architecture, or for a program its source (hklm, hklm_wow6432); version '' when a program has
-- none. Installed now: removed_at IS NULL. first_seen_at: when the device first had the (name, arch) in any version
-- (carried to the rows of later versions, kept across a removal and reinstall); version_since: when this version
-- was last installed; removed_at: when an inventory no longer listed it (replaced by another version, or removed);
-- baseline: listed by the device's first processed inventory of that kind (installed before MMP saw it).
CREATE TABLE device_software (
  device_id     CHAR(36)     NOT NULL,
  kind          VARCHAR(8)   NOT NULL,
  name          VARCHAR(256) NOT NULL,
  arch          VARCHAR(32)  NOT NULL,
  version       VARCHAR(128) NOT NULL,
  publisher     VARCHAR(128) NULL,
  install_date  CHAR(8)      NULL,
  first_seen_at BIGINT       NOT NULL,
  version_since BIGINT       NOT NULL,
  removed_at    BIGINT       NULL,
  baseline      TINYINT(1)   NOT NULL,
  PRIMARY KEY (device_id, kind, name, arch, version),
  KEY ix_name (kind, name, removed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- One row per (device, kind) whose list has been processed: the inventory it came from (seq, collected_at), when the
-- baseline was taken, and whether that list was cut by the client (then nothing is marked removed).
CREATE TABLE device_software_state (
  device_id     CHAR(36)   NOT NULL,
  kind          VARCHAR(8) NOT NULL,
  inventory_seq BIGINT     NOT NULL,
  seen_at       BIGINT     NOT NULL,
  baseline_at   BIGINT     NOT NULL,
  truncated     TINYINT(1) NOT NULL,
  items         INT        NOT NULL,
  PRIMARY KEY (device_id, kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Append-only: one row per change seen between two processed inventories of a device. change_kind: installed (to
-- only), removed (from only), upgraded, downgraded, changed (from and to; changed: the versions differ but compare
-- equal). seen_at: the inventory that showed it; prev_seen_at: the one before, so the change happened in between.
-- The first inventory is the baseline and writes no rows.
CREATE TABLE software_changes (
  id            BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  device_id     CHAR(36)     NOT NULL,
  kind          VARCHAR(8)   NOT NULL,
  name          VARCHAR(256) NOT NULL,
  arch          VARCHAR(32)  NOT NULL,
  change_kind   VARCHAR(12)  NOT NULL,
  from_version  VARCHAR(128) NULL,
  to_version    VARCHAR(128) NULL,
  seen_at       BIGINT       NOT NULL,
  prev_seen_at  BIGINT       NOT NULL,
  inventory_seq BIGINT       NOT NULL,
  KEY ix_device (device_id),               -- with the primary key: a device's changes in id order
  KEY ix_seen (seen_at),
  KEY ix_name (kind, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Append-only: finished jobs that change software (pkg.upgrade: kind pkg; wua.install: kind program), from their
-- RESULT. A change whose window (prev_seen_at, seen_at] holds such a job of its device and kind is "likely by" the
-- newest of them (read time).
CREATE TABLE software_jobs (
  job_id      CHAR(36)    NOT NULL PRIMARY KEY,
  device_id   CHAR(36)    NOT NULL,
  kind        VARCHAR(8)  NOT NULL,
  action      VARCHAR(32) NOT NULL,
  finished_at BIGINT      NOT NULL,
  KEY ix_device_kind_finished (device_id, kind, finished_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
