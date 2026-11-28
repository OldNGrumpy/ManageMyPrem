-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- N233: a reboot-after-install device whose reboot job expired after a successful install is reboot_outstanding
-- (18 characters), a class the column has to hold.
ALTER TABLE rollout_devices MODIFY class VARCHAR(32) NOT NULL;
