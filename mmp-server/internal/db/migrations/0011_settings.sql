-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 9a: groups and per-device SETTINGS (LLD Server 4.1, 6.2). Static groups only: a rule lists device IDs, admin
-- tags and classes (JSON {"device_ids":[..],"tags":[..],"classes":[..],"all":bool}); a device is a member when any
-- entry matches. settings holds the fields of Common 5.11 the group sets. Inventory-based (dynamic) groups come later.
CREATE TABLE `groups` (
  group_id   CHAR(36)     NOT NULL PRIMARY KEY,
  name       VARCHAR(64)  NOT NULL,
  kind       VARCHAR(16)  NOT NULL DEFAULT 'static',
  priority   INT          NOT NULL,
  rule       JSON         NOT NULL,
  rule_scope VARCHAR(16)  NOT NULL DEFAULT 'authz',
  settings   JSON         NOT NULL,
  updated_by VARCHAR(255) NOT NULL,
  updated_at DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_group_name (name),
  UNIQUE KEY uq_group_priority (priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Every SETTINGS the server signed; the latest is MAX(settings_version) per device. values_hash covers the values
-- (not device_id, version, issued_at), so an unchanged result isn't signed again. sources: which group set what.
CREATE TABLE device_settings (
  device_id        CHAR(36)     NOT NULL,
  settings_version BIGINT       NOT NULL,
  digest           CHAR(71)     NOT NULL,
  values_hash      CHAR(64)     NOT NULL,
  envelope         MEDIUMBLOB   NOT NULL,
  sources          JSON         NOT NULL,
  created_at       DATETIME(6)  NOT NULL,
  PRIMARY KEY (device_id, settings_version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
