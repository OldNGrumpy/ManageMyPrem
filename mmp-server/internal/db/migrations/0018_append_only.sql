-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 12 (N154, decided 26 Nov): audit_log and job_results are append-only for every account. The run-time
-- account has no UPDATE or DELETE grant on them either (mmp-admin db grants); these triggers also stop the migration
-- account and anyone with full rights on the schema. Retention of audit rows drops partitions (LLD Server 11.2).
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log FOR EACH ROW
	SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only (N154)';
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log FOR EACH ROW
	SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_log is append-only (N154)';
CREATE TRIGGER job_results_no_update BEFORE UPDATE ON job_results FOR EACH ROW
	SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'job_results is append-only (N154)';
CREATE TRIGGER job_results_no_delete BEFORE DELETE ON job_results FOR EACH ROW
	SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'job_results is append-only (N154)';
