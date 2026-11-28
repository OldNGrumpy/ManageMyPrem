-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Slice 6b: a rollout's "reboot after install" (N222). Each ring batch holds a wua.install job and a system.reboot
-- job per device under one Merkle root; the reboot job is approved with the batch but not delivered until the rollout
-- engine releases it, after the install finished with outcome ok.

-- The job this job waits for: not delivered while set (the engine clears it, or cancels the job).
ALTER TABLE jobs ADD COLUMN held_for_job CHAR(36) NULL;

-- The device's reboot job in a reboot-after-install rollout and what the engine did with it: NULL (held),
-- released, skipped: nothing_to_do, cancelled: <why>.
ALTER TABLE rollout_devices ADD COLUMN reboot_job_id CHAR(36) NULL, ADD COLUMN reboot_note VARCHAR(64) NULL;
