-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- fix-cert-times: every DATETIME is UTC from now on (db.Open sets the session time zone to +00:00). Until now the
-- session zone was SYSTEM, so the values written with NOW(6) are in the database host's zone; this converts them.
-- Two columns were already UTC and stay as they are: device_certs.not_after (written from Go in UTC) and
-- audit_log.ts (written from Go in UTC, and hash-chained). On a host whose zone is UTC this changes nothing.
UPDATE trust_objects SET imported_at = CONVERT_TZ(imported_at, 'SYSTEM', '+00:00');
UPDATE devices SET last_seen_at = CONVERT_TZ(last_seen_at, 'SYSTEM', '+00:00'), boot_changed_at = CONVERT_TZ(boot_changed_at, 'SYSTEM', '+00:00');
UPDATE device_certs SET issued_at = CONVERT_TZ(issued_at, 'SYSTEM', '+00:00'), first_used_at = CONVERT_TZ(first_used_at, 'SYSTEM', '+00:00'), revoked_at = CONVERT_TZ(revoked_at, 'SYSTEM', '+00:00');
UPDATE jobs SET created_at = CONVERT_TZ(created_at, 'SYSTEM', '+00:00');
UPDATE job_results SET received_at = CONVERT_TZ(received_at, 'SYSTEM', '+00:00');
UPDATE results_quarantine SET received_at = CONVERT_TZ(received_at, 'SYSTEM', '+00:00');
UPDATE status_reports SET received_at = CONVERT_TZ(received_at, 'SYSTEM', '+00:00');
UPDATE change_log SET created_at = CONVERT_TZ(created_at, 'SYSTEM', '+00:00');
UPDATE longpoll_sessions SET started_at = CONVERT_TZ(started_at, 'SYSTEM', '+00:00');
UPDATE intake_rejections SET first_seen = CONVERT_TZ(first_seen, 'SYSTEM', '+00:00');
UPDATE alerts SET created_at = CONVERT_TZ(created_at, 'SYSTEM', '+00:00');
UPDATE users SET last_seen_at = CONVERT_TZ(last_seen_at, 'SYSTEM', '+00:00');
UPDATE webauthn_credentials SET created_at = CONVERT_TZ(created_at, 'SYSTEM', '+00:00');
UPDATE batches SET created_at = CONVERT_TZ(created_at, 'SYSTEM', '+00:00');
UPDATE device_record_drafts SET created_at = CONVERT_TZ(created_at, 'SYSTEM', '+00:00');
