-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Patch status, steps 1 and 2 (docs/patch-status.md): what the newest verified scan of each device reported missing,
-- what its inventories carry (OS, build, restart pending, installed KBs) and their history. Every row is derived from
-- RESULT and INVENTORY envelopes the server verified against the device's executor key, written in the intake
-- transaction of the object it comes from (package patchstate). Times are Unix seconds as in the signed objects.

-- One row per device: the newest successful scan (wua.scan or pkg.list_updates, finished, structured_valid) and the
-- newest failed one. scanned_at NULL: no successful scan yet. n_critical is NULL for pkg; n_security is NULL where
-- the package manager doesn't map advisories (security_known false). exact is false only for a truncated list
-- without counts (the numbers are then lower bounds). last_change_at is the newest finished wua.install or
-- pkg.upgrade; changed_since is it when it is after scanned_at (the list is stale until the next scan).
CREATE TABLE device_scan (
  device_id       CHAR(36)     NOT NULL PRIMARY KEY,
  kind            VARCHAR(8)   NULL,     -- wua / pkg
  job_id          CHAR(36)     NULL,
  run_id          CHAR(36)     NULL,
  scanned_at      BIGINT       NULL,     -- the RESULT's finished_at
  received_at     DATETIME(6)  NULL,
  source          VARCHAR(16)  NULL,     -- wua source_used / pkg manager
  source_endpoint VARCHAR(512) NULL,
  truncated       TINYINT(1)   NULL,
  security_known  TINYINT(1)   NULL,     -- NULL for wua
  n_critical      INT          NULL,
  n_security      INT          NULL,
  n_other         INT          NULL,
  n_total         INT          NULL,
  exact           TINYINT(1)   NULL,
  changed_since   BIGINT       NULL,
  last_change_at  BIGINT       NULL,
  last_failed_at  BIGINT       NULL,
  last_failure    VARCHAR(64)  NULL,
  last_failed_job CHAR(36)     NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The listed updates of the newest successful scan, replaced as a whole per device. wua rows fill update_id .. reboot,
-- pkg rows name .. security (security NULL when the scan's security_known is false).
CREATE TABLE device_missing (
  device_id    CHAR(36)     NOT NULL,
  ord          INT          NOT NULL,
  kind         VARCHAR(8)   NOT NULL,
  update_id    CHAR(36)     NULL,
  kb           VARCHAR(10)  NULL,
  title        VARCHAR(200) NULL,
  severity     VARCHAR(16)  NULL,
  categories   JSON         NULL,
  size         BIGINT       NULL,
  reboot       VARCHAR(8)   NULL,
  name         VARCHAR(128) NULL,
  from_version VARCHAR(100) NULL,
  to_version   VARCHAR(100) NULL,
  security     TINYINT(1)   NULL,
  PRIMARY KEY (device_id, ord),
  KEY ix_update (kind, update_id),
  KEY ix_package (kind, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- One row per (UTC day of scanned_at, device): the counts of the newest scan of that day (trend charts).
CREATE TABLE patch_daily (
  day            DATE       NOT NULL,
  device_id      CHAR(36)   NOT NULL,
  kind           VARCHAR(8) NOT NULL,
  n_critical     INT        NULL,
  n_security     INT        NULL,
  n_other        INT        NOT NULL,
  n_total        INT        NOT NULL,
  exact          TINYINT(1) NOT NULL,
  security_known TINYINT(1) NULL,
  scanned_at     BIGINT     NOT NULL,
  PRIMARY KEY (day, device_id),
  KEY ix_device_day (device_id, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- One row per device from the merged sections of its newest INVENTORY. version: Linux VERSION_ID, Windows
-- major.minor; build: Windows major.minor.build.ubr; kbs_seen: an updates.qfe list was processed (the KBs of the first
-- one are the baseline).
CREATE TABLE device_os (
  device_id       CHAR(36)     NOT NULL PRIMARY KEY,
  inventory_seq   BIGINT       NOT NULL,
  collected_at    BIGINT       NOT NULL,
  family          VARCHAR(16)  NULL,
  os_id           VARCHAR(64)  NULL,
  version         VARCHAR(64)  NULL,
  build           VARCHAR(64)  NULL,
  edition         VARCHAR(64)  NULL,
  display_version VARCHAR(64)  NULL,
  product_name    VARCHAR(128) NULL,
  kernel          VARCHAR(128) NULL,
  reboot_pending  TINYINT(1)   NULL,
  reboot_sources  JSON         NULL,
  kbs_seen        TINYINT(1)   NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- A row whenever version, build or kernel changed between two inventories (append-only).
CREATE TABLE device_os_history (
  id          BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  device_id   CHAR(36)     NOT NULL,
  at          BIGINT       NOT NULL,
  old_version VARCHAR(64)  NULL,
  new_version VARCHAR(64)  NULL,
  old_build   VARCHAR(64)  NULL,
  new_build   VARCHAR(64)  NULL,
  old_kernel  VARCHAR(128) NULL,
  new_kernel  VARCHAR(128) NULL,
  KEY ix_device_at (device_id, at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Windows updates.qfe per device. baseline: present in the first processed list; removed_at: a later inventory no
-- longer lists it (cleared when it returns); installed_job: the newest finished wua.install that reported it installed.
CREATE TABLE device_kbs (
  device_id     CHAR(36)    NOT NULL,
  kb            VARCHAR(10) NOT NULL,
  first_seen_at BIGINT      NOT NULL,
  last_seen_at  BIGINT      NOT NULL,
  removed_at    BIGINT      NULL,
  baseline      TINYINT(1)  NOT NULL,
  installed_job CHAR(36)    NULL,
  PRIMARY KEY (device_id, kb)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- (device, KB, job) of each finished wua.install row with result installed, kept whether or not an inventory has
-- listed the KB yet, so both arrival orders link device_kbs.installed_job.
CREATE TABLE kb_installs (
  device_id   CHAR(36)    NOT NULL,
  kb          VARCHAR(10) NOT NULL,
  job_id      CHAR(36)    NOT NULL,
  finished_at BIGINT      NOT NULL,
  PRIMARY KEY (device_id, kb, job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Server-side options set in the GUI (audited as option.set). A missing row means the default.
CREATE TABLE server_options (
  name       VARCHAR(64)  NOT NULL PRIMARY KEY,
  value      VARCHAR(255) NOT NULL,
  updated_by VARCHAR(255) NOT NULL,
  updated_at DATETIME(6)  NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
