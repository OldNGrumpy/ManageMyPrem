-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 11b: OIDC sign-in (LLD Server 4.5, 8.1, 8.2; HLD 4.1). oidc_identities links a provider's subject to a user
-- (users.kind = 'oidc'), with the groups of its last sign-in or sync. oidc_group_mappings maps a provider's group to a
-- role (admin-managed); role_bindings rows with source = 'oidc_group' are derived from them and recomputed at every
-- sign-in and in the 6-hourly sync. Direct bindings (source = 'direct') are never touched by the recompute.
CREATE TABLE oidc_identities (
  provider      VARCHAR(64)  NOT NULL,
  subject       VARCHAR(255) NOT NULL,
  user_id       CHAR(36)     NOT NULL,
  username      VARCHAR(255) NOT NULL,          -- the provider's user name claim at the last sign-in
  directory_id  VARCHAR(255) NOT NULL,          -- the ID the sync looks the user up by: Entra oid, Keycloak sub
  last_groups   TEXT         NOT NULL,          -- JSON array of group IDs/names
  last_login_at DATETIME(6)  NULL,
  last_sync_at  DATETIME(6)  NULL,
  PRIMARY KEY (provider, subject),
  UNIQUE KEY uq_oidc_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE oidc_group_mappings (
  provider   VARCHAR(64)  NOT NULL,
  group_id   VARCHAR(255) NOT NULL,
  role_id    VARCHAR(64)  NOT NULL,
  created_by VARCHAR(255) NOT NULL,
  created_at DATETIME(6)  NOT NULL,
  PRIMARY KEY (provider, group_id, role_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
