-- SPDX-License-Identifier: AGPL-3.0-only
-- Repository: https://github.com/OldNGrumpy/ManageMyPrem
--
-- OIDC RP-initiated logout (slice 11b follow-up): a session from an OIDC sign-in keeps its provider and the ID token
-- it was issued for, the id_token_hint of the provider's end_session_endpoint at sign-out. Both go with the row.
ALTER TABLE sessions
  ADD COLUMN oidc_provider VARCHAR(64) NULL,
  ADD COLUMN id_token      TEXT        NULL;
