# Contributing to ManageMyPrem

Thank you for your interest in ManageMyPrem (MMP). This page explains what is needed before a contribution can be merged.

## Contributor agreement

Every contribution needs a signed **[Contributor Agreement](CLA.md)** before it is merged. The agreement lets the owner
license the project under the AGPLv3 and, where needed, under other terms, and it promises that accepted contributions
stay available under the AGPLv3 or another OSI-approved license.

- **Once the repository is public,** signing is done with CLA Assistant: the first time you open a pull request, a bot
  asks you to accept the agreement with your GitHub account. It takes one click.
- **Until then,** the repository is private and outside contributions aren't accepted yet.
- **Contributing for an employer or another organisation?** The organisation must agree too. Fill in the entity fields
  in Section 13 of the agreement.
- **Earlier contributions** you want covered can be listed in the same section.

## License

ManageMyPrem is licensed under the **GNU Affero General Public License v3.0 only** ([LICENSE](LICENSE)).
The exception is the brand assets: the name, the logos, lockups, favicon and icons
(`mmp-server/internal/gui/static/brand/`) are not licensed under the AGPL. See [TRADEMARKS.md](TRADEMARKS.md).
Don't change those files in a contribution; open an issue instead.

Every source file (not the brand assets) starts with these two lines, in the file's comment syntax:

```
SPDX-License-Identifier: AGPL-3.0-only
Repository: https://github.com/OldNGrumpy/ManageMyPrem
```

Don't add a contact line or your own copyright line to the header.

## Dependencies

New dependencies must be under a license compatible with the AGPLv3: MIT, BSD, ISC, Apache-2.0, MPL-2.0, LGPL or
GPL-3.0. GPL-2.0-only and non-free terms can't be used. Name the dependency and its license in the pull request. The
project prefers the Go standard library where it is reasonable.

## Before you start

- **Design changes** (protocol, signed object types, security rules, the client/server contract): open an issue first.
  The design documents are the contract, and changes to them are decided before code is written.
- **Bug fixes and small improvements:** a pull request is fine; reference the issue if one exists.

## Pull requests

- Keep each pull request to one change, with a short description of what and why.
- Go code: `gofmt`, and `go test ./...` passes, including the contract test vectors in `ContractVectors/testvectors`.
- A change to a contract rule comes with new or updated test vectors.
- Don't include secrets, keys, real hostnames or other people's data, also not in tests or logs.

## Security issues

Don't report security problems in public issues. Once the repository is public, use GitHub's **private vulnerability
reporting** (the *Security* tab of the repository).
