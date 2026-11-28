-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 8: checkpoint parts (LLD Server 4.1, HLD R163), apart from trust_objects. A set is complete when parts
-- 1..parts are in and it passed the checks of 6.1 step 5; passed_at is then set on every part. The newest set is
-- the passed set with the highest passed_at (5.5). Old sets and their envelopes are kept.
CREATE TABLE revocation_checkpoints (
  digest          CHAR(71)     NOT NULL PRIMARY KEY,
  set_id          CHAR(36)     NOT NULL,
  part            INT          NOT NULL,
  parts           INT          NOT NULL,
  revocation_seq  BIGINT       NOT NULL,
  checkpoint_base BIGINT       NOT NULL,
  head_digest     CHAR(71)     NOT NULL,
  recovery        BOOLEAN      NOT NULL DEFAULT FALSE,
  envelope        MEDIUMBLOB   NOT NULL,
  created_at      DATETIME(6)  NOT NULL,
  imported_by     VARCHAR(255) NOT NULL,
  policy_version  BIGINT       NULL,
  passed_at       DATETIME(6)  NULL,
  UNIQUE KEY uq_set_part (set_id, part),
  KEY ix_created (created_at),
  KEY ix_passed (passed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
