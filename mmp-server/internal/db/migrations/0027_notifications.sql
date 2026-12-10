-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- E-mail notifications (docs/notifications.md): who gets which alerts, the outbox of mails, and the mark that each
-- alert is enqueued once. The SMTP transport and its secrets are in the server config, never in the database.

-- Recipients, set in the GUI (or mmp-admin notify recipient). Never deleted: a recipient is disabled (the outbox
-- and the audit rows keep pointing at it). min_severity: warning, error, high or critical; kinds: a JSON array of
-- alert kinds, [] = every kind.
CREATE TABLE notify_recipients (
  recipient_id BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  address      VARCHAR(254) NOT NULL,
  enabled      TINYINT(1)   NOT NULL DEFAULT 1,
  min_severity VARCHAR(16)  NOT NULL DEFAULT 'warning',
  kinds        JSON         NOT NULL,
  note         VARCHAR(255) NOT NULL DEFAULT '',
  created_by   VARCHAR(255) NOT NULL,
  created_at   DATETIME(6)  NOT NULL,
  updated_by   VARCHAR(255) NOT NULL,
  updated_at   DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_address (address)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The outbox: one row per mail. kind: alerts (a digest of one or more alerts) or test. state: queued, sent or
-- failed (given up). last_error is a short code and a text without secrets. Sent and failed rows are pruned by the
-- retention account (notify.PruneOutbox).
CREATE TABLE notify_outbox (
  mail_id         BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  recipient_id    BIGINT       NULL,
  address         VARCHAR(254) NOT NULL,
  kind            VARCHAR(16)  NOT NULL,
  subject         VARCHAR(255) NOT NULL,
  body            MEDIUMTEXT   NOT NULL,
  alert_ids       JSON         NOT NULL,
  severity        VARCHAR(16)  NOT NULL DEFAULT '',
  state           VARCHAR(16)  NOT NULL,
  attempts        INT          NOT NULL DEFAULT 0,
  next_attempt_at DATETIME(6)  NULL,
  last_error      VARCHAR(255) NULL,
  created_at      DATETIME(6)  NOT NULL,
  sent_at         DATETIME(6)  NULL,
  KEY ix_due (state, next_attempt_at),
  KEY ix_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The worker's mark (one row, name 'alerts'): while notifications are off (no notify.smtp) baseline_alert_id follows
-- the newest alert, so turning them on sends nothing that was raised before.
CREATE TABLE notify_state (
  name              VARCHAR(32) NOT NULL PRIMARY KEY,
  enabled           TINYINT(1)  NOT NULL,
  baseline_alert_id BIGINT      NOT NULL,
  updated_at        DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Each alert is enqueued once: notified_at is set in the transaction that writes its mails (or decides that nobody
-- gets it). Existing alerts stay NULL and below the baseline.
ALTER TABLE alerts ADD COLUMN notified_at DATETIME(6) NULL, ADD KEY ix_notify (notified_at, alert_id);
