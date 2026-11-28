-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 5: real enrollment (LLD Server 4.2, 5.1, 5.2). Tokens are stored as SHA-256 only; an enrollment holds the
-- CSR and the executor key the device reported until an admin approves or rejects it. Times the flow compares are
-- BIGINT Unix seconds.

CREATE TABLE enrollment_tokens (
  token_hash       CHAR(64)     NOT NULL PRIMARY KEY, -- hex SHA-256 of the token string
  created_by       VARCHAR(255) NOT NULL,
  created_at       BIGINT       NOT NULL,
  expires_at       BIGINT       NOT NULL,
  used_at          BIGINT       NULL,
  revoked_at       BIGINT       NULL,
  revoked_by       VARCHAR(255) NULL,
  proposed_classes JSON         NOT NULL,
  attempts         INT          NOT NULL DEFAULT 0, -- failed enrollment attempts; 5 burn the token (5.1)
  note             VARCHAR(255) NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE enrollments (
  enrollment_id     CHAR(36)     NOT NULL PRIMARY KEY,
  token_hash        CHAR(64)     NOT NULL,
  poll_secret_hash  CHAR(64)     NOT NULL,
  csr_der           BLOB         NOT NULL,
  executor_key_id   VARCHAR(64)  NOT NULL,
  executor_alg      VARCHAR(16)  NOT NULL,
  executor_pub      VARCHAR(255) NOT NULL,
  os_family         VARCHAR(32)  NOT NULL,
  hostname_reported VARCHAR(255) NOT NULL,
  source_ip         VARCHAR(64)  NOT NULL,
  state             VARCHAR(16)  NOT NULL,              -- pending / approved / rejected / expired / issued
  device_id         CHAR(36)     NULL,
  record_version    BIGINT       NULL,                  -- the record that must be signed before the certificate
  cert_serial       VARCHAR(64)  NULL,
  cert_der          BLOB         NULL,                  -- kept so a lost answer can be fetched again
  created_at        BIGINT       NOT NULL,
  decided_by        VARCHAR(255) NULL,
  decided_at        BIGINT       NULL,
  UNIQUE KEY uq_token (token_hash),
  KEY ix_state (state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
