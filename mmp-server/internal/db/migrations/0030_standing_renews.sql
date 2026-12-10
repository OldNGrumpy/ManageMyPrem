-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Renewal of standing approvals (docs/standing-renewal.md): a renewal is a new standing approval, created from an
-- expiring one (mmp-admin standing renew, or the Renew button on its page), signed by approvers like any other.
--   renews  the standing_id of the approval this one renews; NULL for an approval made from scratch. Not part of the
--           signed payload: it is the server's link, used for the "renewal pending / active" notes, the "Replaced
--           by" line and the hand-over of schedules and rollouts once the renewal is active.
ALTER TABLE standing_approvals ADD COLUMN renews CHAR(36) NULL AFTER created_by, ADD KEY ix_standing_renews (renews);
