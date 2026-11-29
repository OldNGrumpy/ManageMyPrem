# ManageMyPrem 0.15.0-alpha.2

**Alpha, for testing only: not for production.** Interfaces, the wire contract and the database schema may still change without a migration path between alpha releases.

This alpha fixes two security issues found in a review of 0.15.0-alpha.1 and brings a redesigned web GUI. What ManageMyPrem is and what works is described in the 0.15.0-alpha.1 notes (`docs/release-notes-0.15.0-alpha.1.md`); everything there still applies unless this page says otherwise.

## Security fixes

- **Windows: the agent account could get SYSTEM rights.** When a client update was handed over, the executor (SYSTEM) opened a file path chosen by the agent without checking it. A compromised agent account could name a pipe or network path it serves and impersonate the executor. The executor now builds the path itself and opens only a regular local file, without following links, with identification-only impersonation. The installer also limits the agent service to `SeChangeNotifyPrivilege`; until now it had the default set, including `SeImpersonatePrivilege`. Affects the Windows client of 0.15.0-alpha.1.
- **Enrollment didn't prove possession of the executor key.** Someone holding an enrollment token who knew an enrolled device's executor public key could request a re-enrollment of that device. After an admin approved it and an approver signed the device record, they got that device's agent certificate, with access to its job contents, and the real device's certificates were revoked. Running code or forging results was never possible: both need the executor's private key. The enrollment request now carries an `ENROLL_PROOF`, the executor's signature over the agent's certificate request and the token. The server checks it before the token counts as used, and a failed proof counts toward the five failures that burn a token.

## Breaking change: upgrade the server first

A 0.15.0-alpha.1 client can't **enroll** against a 0.15.0-alpha.2 server: it sends no `ENROLL_PROOF`, and the server refuses the request (HTTP 400) without using up the token. Clients that are already enrolled keep working with the new server.

1. **Server:** stop `mmp-serve` and `mmp-worker`, replace `mmp-server` and `mmp-admin` from the new tarball, run `mmp-server migrate --config /etc/mmp/migrate.json` (migration 0019 adds an optional job label), re-apply the grants if the run-time account is restricted (`mmp-admin db grants … | mariadb`), start both services.
2. **Admin tools:** replace `mmp-sign` and `mmp-approve` with the 0.15.0-alpha.2 builds. They share the contract library with the server.
3. **Clients:** update them with a signed `client.update` TASK for the alpha.2 package (`mmp-admin artifact upload`, `mmp-admin export client-update --task-id … --artifact … --version 0.15.0-alpha.2`), or reinstall. The Windows security fix takes effect only on clients running alpha.2. An in-place update from alpha.1 to alpha.2 wasn't tested as such: both MSIs carry ProductVersion 0.15.0, and the installer's upgrade rule replaces an installed version of any number while keeping its state (the same rule the update rollback uses). If an update fails, reinstall the client.

## Web GUI

- **Names first, IDs second.** Lists and pages lead with task names, host names, rollouts, schedules and users. IDs and digests are short chips with a Copy button, and full values sit in a "Technical details" box. States read as phrases with a reason line. "Part of" names the rollout (with ring) or schedule a job belongs to.
- A grouped sidebar with waiting counts, and one search box that takes a name, a label or an ID.
- **Optional job and batch label.** It is display text on the server only, in no signed object. The GUI marks it as the requester's label and "not signed", and `mmp-approve` never shows it: approvers decide on verified content only.
- Times are shown in the browser's time zone, with UTC (marked as UTC) on hover. Form times are entered locally and sent as UTC.
- Approvals as cards. Pending jobs and batches can be **cancelled from the approval card and the review page**, and a new **batch page** lists a batch's jobs and cancels the whole batch. Where cancel isn't offered, the page says why.

## Known gaps

All known gaps of 0.15.0-alpha.1 still apply, including:

- The server runs as root without systemd sandboxing (`INSTALL.md` 1.5) while it holds the device CA key and the job key. Run it on a host of its own. The server TLS CA has no name constraints, so trust it in a browser only on the machines you administer from.
- Version ordering of pre-releases (`-alpha.N`) isn't SemVer-correct against final versions yet: `0.15.0-alpha.2` sorts above `0.15.0-alpha.1`, but also above a later `0.15.0`.
- The MSI is built with wixl and signed with a self-signed certificate, so Windows warns about the publisher.
- The job label can be set in the GUI only: `mmp-admin job create` has no `--label`, and the admin API can't set one.
- GUI lists show the newest 200 rows without paging, and the audit log's filters match stored IDs, not names.

## Verifying the downloads

As for 0.15.0-alpha.1: the release page lists the fingerprints of the GPG release key (`ManageMyPrem-release.asc`) and of the code-signing certificate (`ManageMyPrem-codesign.cer`). Both are the same keys as for alpha.1. Compare them with a second channel before trusting either.

1. `gpg --import ManageMyPrem-release.asc`, then `gpg --fingerprint`: compare.
2. `gpg --verify SHA256SUMS.asc SHA256SUMS`, then `sha256sum -c SHA256SUMS` (Windows: `Get-FileHash -Algorithm SHA256 FILE` and compare).
3. Each artifact also has a detached signature, for example `gpg --verify mmp-client_0.15.0-alpha.2_amd64.deb.asc mmp-client_0.15.0-alpha.2_amd64.deb`. The deb and rpm carry no embedded package signature in this alpha.
4. MSI (Windows): `Get-AuthenticodeSignature .\mmp-client-0.15.0-alpha.2-x64.msi`.

## Licence

AGPL-3.0-only, except the brand assets (`TRADEMARKS.md`). Contributions need the CLA (`CLA.md`, `CONTRIBUTING.md`).
