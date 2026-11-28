-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 2b: approvals (LLD Server 4.3, 4.5, 7.3, 7.4, 8.1, 8.2, 8.4). Local users, the WebAuthn login registry,
-- RBAC, sessions for mmp-approve, batches with Merkle proofs, collected approvals, central sign counters, the
-- approvers of each imported POLICY, and DEVICE_RECORD drafts waiting for an approver.
CREATE TABLE users (
  user_id      CHAR(36)     NOT NULL PRIMARY KEY,
  display_name VARCHAR(255) NOT NULL,
  kind         VARCHAR(16)  NOT NULL,   -- local (oidc and service later)
  state        VARCHAR(16)  NOT NULL,   -- active / disabled
  break_glass  BOOLEAN      NOT NULL DEFAULT FALSE,
  last_seen_at DATETIME(6)  NULL,
  review_flag  BOOLEAN      NOT NULL DEFAULT FALSE,
  UNIQUE KEY uq_display_name (display_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The login registry (8.1, HLD R217). Approvals never use it; they use POLICY.approvers only (7.4).
CREATE TABLE webauthn_credentials (
  key_id            VARCHAR(64)   NOT NULL PRIMARY KEY,   -- wa: of the credential ID
  user_id           CHAR(36)      NOT NULL,
  credential_id     VARCHAR(1400) NOT NULL,               -- base64url
  alg               INT           NOT NULL,               -- COSE
  public_key_spki   BLOB          NOT NULL,
  aaguid            CHAR(36)      NULL,
  attestation_fmt   VARCHAR(32)   NOT NULL,
  attestation_type  VARCHAR(16)   NOT NULL,               -- none / self / basic / anchored
  device_bound      BOOLEAN       NOT NULL,
  backup_eligible   BOOLEAN       NOT NULL,
  sign_count        BIGINT        NOT NULL,
  purpose           VARCHAR(16)   NOT NULL,               -- login / approver / both
  in_policy_version BIGINT        NULL,                   -- NULL = pending (8.4 step 4)
  created_at        DATETIME(6)   NOT NULL,
  KEY ix_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE roles (
  role_id     VARCHAR(64)  NOT NULL PRIMARY KEY,
  description VARCHAR(255) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE role_permissions (
  role_id      VARCHAR(64)  NOT NULL,
  action       VARCHAR(32)  NOT NULL,
  task_scope   VARCHAR(255) NOT NULL,   -- * or a task_id
  device_scope VARCHAR(255) NOT NULL,   -- * or a device_id (groups later)
  PRIMARY KEY (role_id, action, task_scope, device_scope)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE role_bindings (
  principal_kind VARCHAR(16) NOT NULL,
  principal_id   VARCHAR(64) NOT NULL,
  role_id        VARCHAR(64) NOT NULL,
  source         VARCHAR(16) NOT NULL,
  PRIMARY KEY (principal_kind, principal_id, role_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE sessions (
  session_id_hash CHAR(64)    NOT NULL PRIMARY KEY,
  user_id         CHAR(36)    NOT NULL,
  auth_level      VARCHAR(16) NOT NULL,
  auth_at         BIGINT      NOT NULL,
  created_at      BIGINT      NOT NULL,
  last_seen_at    BIGINT      NOT NULL,
  client          VARCHAR(16) NOT NULL,
  KEY ix_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Single-use WebAuthn ceremonies: a sign-in nonce (8.1) or a registration challenge with go-webauthn's session data.
CREATE TABLE auth_challenges (
  challenge_id CHAR(36)    NOT NULL PRIMARY KEY,
  purpose      VARCHAR(16) NOT NULL,
  user_id      CHAR(36)    NULL,
  nonce        VARBINARY(64) NOT NULL,
  data         MEDIUMBLOB  NULL,
  expires_at   BIGINT      NOT NULL,
  used_at      BIGINT      NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- One-time codes that let a user register a credential without a session (the first credential; N162).
CREATE TABLE registration_codes (
  code_hash  CHAR(64)     NOT NULL PRIMARY KEY,
  user_id    CHAR(36)     NOT NULL,
  purpose    VARCHAR(16)  NOT NULL,
  created_by VARCHAR(255) NOT NULL,
  expires_at BIGINT       NOT NULL,
  used_at    BIGINT       NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE batches (
  batch_id       CHAR(36)     NOT NULL PRIMARY KEY,
  task_digest    CHAR(71)     NOT NULL,
  params_hash    CHAR(71)     NOT NULL,
  count          INT          NOT NULL,
  root           CHAR(71)     NULL,
  state          VARCHAR(20)  NOT NULL,
  requested_by   VARCHAR(255) NOT NULL,
  outside_window BOOLEAN      NOT NULL DEFAULT FALSE,
  created_at     DATETIME(6)  NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE batch_proofs (
  job_id   CHAR(36) NOT NULL PRIMARY KEY,
  batch_id CHAR(36) NOT NULL,
  idx      INT      NOT NULL,
  proof    JSON     NOT NULL,
  KEY ix_batch (batch_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE approvals (
  approval_id     CHAR(36)     NOT NULL PRIMARY KEY,
  digest          CHAR(71)     NOT NULL,
  subject_kind    VARCHAR(8)   NOT NULL,   -- job / batch
  subject         CHAR(71)     NOT NULL,   -- job digest or batch root
  role            VARCHAR(8)   NOT NULL,
  user_id         CHAR(36)     NOT NULL,
  key_id          VARCHAR(64)  NOT NULL,
  origin          VARCHAR(255) NOT NULL,
  sign_count      BIGINT       NOT NULL,
  backup_eligible BOOLEAN      NOT NULL,
  created_at      BIGINT       NOT NULL,
  expires_at      BIGINT       NOT NULL,
  envelope        MEDIUMBLOB   NOT NULL,
  UNIQUE KEY uq_digest (digest),
  KEY ix_subject (subject)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE credential_counters (
  key_id           VARCHAR(64) NOT NULL PRIMARY KEY,
  max_sign_count   BIGINT      NOT NULL,
  last_approval_at BIGINT      NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE policy_approvers (
  policy_version BIGINT      NOT NULL,
  key_id         VARCHAR(64) NOT NULL,
  user_id        CHAR(36)    NOT NULL,
  roles          JSON        NOT NULL,
  device_bound   BOOLEAN     NOT NULL,
  aaguid         CHAR(36)    NULL,
  PRIMARY KEY (policy_version, key_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- DEVICE_RECORDs waiting for an approver (enrollment approval, LLD Server 5.1 step 4; dev-enroll until slice 3).
CREATE TABLE device_record_drafts (
  device_id      CHAR(36)     NOT NULL,
  record_version BIGINT       NOT NULL,
  payload        MEDIUMBLOB   NOT NULL,
  state          VARCHAR(16)  NOT NULL,   -- pending / signed
  created_by     VARCHAR(255) NOT NULL,
  created_at     DATETIME(6)  NOT NULL,
  PRIMARY KEY (device_id, record_version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE jobs ADD COLUMN outside_window BOOLEAN NOT NULL DEFAULT FALSE;
