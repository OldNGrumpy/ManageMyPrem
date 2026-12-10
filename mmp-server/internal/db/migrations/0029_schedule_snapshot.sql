-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- A schedule's rule-based targets (every active device, tags, classes) are resolved to a device list when the
-- schedule is saved or its matching is updated, and the scheduler plans for the device IDs of the rule plus that list
-- (docs/gui-names-first.md "Schedules: create and change"). Devices that start matching a tag or class later are not
-- planned for until someone updates the matching. The rule stays, so the list can be resolved again.
--   matched_devices  JSON array of device IDs: what the rule's all/tags/classes matched at matched_at (the rule's
--                    explicit device_ids are not in it: they are in the rule)
--   matched_at       when it was resolved; NULL for a schedule whose rule has no all/tags/classes
--   matched_by       who: the actor (user:<id>, admin:<name>), or 'migration' for the resolution below
ALTER TABLE schedules
  ADD COLUMN matched_devices JSON         NOT NULL DEFAULT '[]',
  ADD COLUMN matched_at      DATETIME(6)  NULL,
  ADD COLUMN matched_by      VARCHAR(255) NULL;

-- The upgrade resolves every existing schedule's rule once, as Members does (active devices with a device record), so
-- the devices a schedule plans for are the same right after the upgrade as right before it.
UPDATE schedules s SET
  matched_devices = (
    SELECT COALESCE(JSON_ARRAYAGG(d.device_id ORDER BY d.device_id), JSON_ARRAY()) FROM devices d
    WHERE d.state = 'active' AND d.record_version > 0 AND (
      COALESCE(JSON_CONTAINS(s.rule, 'true', '$.all'), 0) = 1
      OR COALESCE(JSON_OVERLAPS(JSON_EXTRACT(s.rule, '$.tags'),
           (SELECT JSON_ARRAYAGG(t.tag) FROM device_tags t WHERE t.device_id = d.device_id)), 0)
      OR COALESCE(JSON_OVERLAPS(JSON_EXTRACT(s.rule, '$.classes'), d.classes), 0))),
  matched_at = NOW(6), matched_by = 'migration'
WHERE COALESCE(JSON_CONTAINS(s.rule, 'true', '$.all'), 0) = 1
   OR JSON_LENGTH(JSON_EXTRACT(s.rule, '$.tags')) > 0
   OR JSON_LENGTH(JSON_EXTRACT(s.rule, '$.classes')) > 0;
