-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- Update classification (docs/patch-status.md): the Microsoft Update classification of each listed Windows update,
-- as a key of patchstate.Classifications (security, critical, update_rollup, updates, definition, feature_pack,
-- service_pack, upgrades, drivers, tools, other). wua.scan results of current clients carry it per update; for
-- older results the intake derives it from the English category names. NULL: not known (a localized name, no
-- classification category, or a pkg row). It is shown and filtered on; it never changes the counts or the status.
ALTER TABLE device_missing ADD COLUMN classification VARCHAR(16) NULL AFTER categories;

-- One-time fill of the stored wua lists from their category names, the first match in the order of
-- patchstate.Classifications (as the intake derives it for results without classification), so the views show it
-- before the next scan.
UPDATE device_missing SET classification = CASE
    WHEN JSON_CONTAINS(categories, '"Security Updates"')   THEN 'security'
    WHEN JSON_CONTAINS(categories, '"Critical Updates"')   THEN 'critical'
    WHEN JSON_CONTAINS(categories, '"Update Rollups"')     THEN 'update_rollup'
    WHEN JSON_CONTAINS(categories, '"Updates"')            THEN 'updates'
    WHEN JSON_CONTAINS(categories, '"Definition Updates"') THEN 'definition'
    WHEN JSON_CONTAINS(categories, '"Feature Packs"')      THEN 'feature_pack'
    WHEN JSON_CONTAINS(categories, '"Service Packs"')      THEN 'service_pack'
    WHEN JSON_CONTAINS(categories, '"Upgrades"')           THEN 'upgrades'
    WHEN JSON_CONTAINS(categories, '"Drivers"')            THEN 'drivers'
    WHEN JSON_CONTAINS(categories, '"Tools"')              THEN 'tools'
  END
  WHERE kind = 'wua' AND categories IS NOT NULL AND JSON_VALID(categories);
