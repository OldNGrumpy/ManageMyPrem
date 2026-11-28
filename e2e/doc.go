// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package e2e runs slices 1 and 2a end to end (the slice-1 build notes, the slice-2a build notes): the binaries mmp-server,
// mmp-admin and mmp-sign as child processes against a real MariaDB, with the lab's commands. Every trust object goes
// through the mmp-sign round trip with passphrase-protected key files (export, review, sign, import), including a
// hardened 2-of-3 trust root rotation and journaled revocations. The agent and executor run in the test process,
// talking over the real mTLS agent API and the real IPC socket. Tasks run with the TEST-ONLY stub runner
// (mmp/client/run/stub), since the CI container has no systemd; the lab runs them with systemd-run.
//
//	MMP_TEST_DSN='mmp:secret@tcp(127.0.0.1:3306)/' go test ./...
package e2e
