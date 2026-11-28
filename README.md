# ManageMyPrem

Security-focused, role-based remote management of Linux and Windows machines.

**Status: alpha (0.15.0-alpha.1), for testing only.** See `docs/release-notes-0.15.0-alpha.1.md` and
`INSTALL.md`. Vulnerabilities: `SECURITY.md`.

The design documents are kept outside this repository for now.

| Path | Contents |
|---|---|
| `mmp-common/` | The shared contract library (Go, standard library only): canonical JSON, signed envelopes, schemas, semantic checks, WebAuthn, Merkle, revocation, Windows Update results |
| `ContractVectors/` | Language-neutral test vectors and the Python reference implementation that generates them |
| `mmp-server/` | Server (Go module `mmp/server`): agent, enrollment and admin APIs, web GUI, MariaDB schema, job signing, rollouts; the admin CLI `mmp-admin`; the offline signer `mmp-sign` and the approver tool `mmp-approve` |
| `mmp-client/` | Client (Go module `mmp/client`): `mmp-agent`, `mmp-executor` and `mmp-egress` for Linux and Windows |
| `e2e/` | End-to-end test of server, signer, approver and stub clients against MariaDB |
| `packaging/` | Client packages (deb, rpm, MSI with wixl), server and release builds |
| `docs/` | `mmp-admin.md` (admin commands), `dependencies.md` (third-party modules and licences), release notes |

License: AGPL-3.0-only (see `LICENSE`), except the brand assets (see `TRADEMARKS.md`). Contributions: see
`CONTRIBUTING.md`.
