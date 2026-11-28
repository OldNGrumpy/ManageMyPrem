-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 7: the artifact store (client packages). An admin uploads a file; the server keeps it under its SHA-256 and
-- serves it at <origin>/<hex sha256>, the URL a catalog-signed client.update manifest names (backlog N236).
CREATE TABLE artifacts (
  sha256      CHAR(64)     NOT NULL PRIMARY KEY, -- lowercase hex
  name        VARCHAR(255) NOT NULL,             -- the uploaded file's base name (informational)
  size        BIGINT       NOT NULL,
  uploaded_by VARCHAR(255) NOT NULL,
  uploaded_at DATETIME(6)  NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- When the server last offered a job's artifact to a Windows agent (WorkResponse.artifacts, LLD Client 4.4): offered
-- again after 10 minutes while the job is delivered or queued, so a failed download is retried.
ALTER TABLE jobs ADD COLUMN artifact_offered_at BIGINT NULL;
