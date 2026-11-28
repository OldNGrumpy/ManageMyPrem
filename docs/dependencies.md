# Dependencies

Third-party Go modules, all AGPL-3.0-compatible (HLD R170, File directives). `mmp-common` uses the standard
library only. `mmp-sign` (in `mmp-server`) links only the `x/crypto`, `x/term`, `x/sys`, key store and (slice 12) piv-go and scard modules
below, no database driver.

| Module | Version | License | Used by | For |
|---|---|---|---|---|
| `github.com/go-sql-driver/mysql` | v1.7.1 | MPL-2.0 | `mmp-server`, `e2e` | MariaDB driver. v1.7.1 has no dependencies of its own (v1.8 adds `filippo.io/edwards25519`) |
| `github.com/ncruces/go-sqlite3` | v0.30.0 | MIT | `mmp-client` | Executor state (`state.db`, LLD Client 5.7). Pure Go, no cgo: SQLite 3.50.4 compiled to WebAssembly (SQLite itself is public domain) |
| `github.com/tetratelabs/wazero` | v1.9.0 | Apache-2.0 | `mmp-client` (via go-sqlite3) | WebAssembly runtime |
| `github.com/ncruces/julianday` | v1.0.0 | MIT | `mmp-client` (via go-sqlite3) | Date helpers |
| `golang.org/x/sys` | v0.37.0 | BSD-3-Clause | `mmp-client`, `mmp-server` (via the modules below) | `SO_PEERCRED`, `openat`/`O_NOFOLLOW`, `prctl`; terminal and Windows API calls for `x/term` and `wincred`; the Windows client (slice 3a): `windows` (named pipes, tokens, Job Objects, security descriptors, NCrypt by lazy DLL calls), `windows/svc` (services), `windows/registry` |
| `golang.org/x/crypto` | v0.43.0 | BSD-3-Clause | `mmp-server` (`internal/keyfile`, `mmp-sign`) | Argon2id and XChaCha20-Poly1305 of the key file (slice 2a). **Slice 12 (N350):** the h1 hash in `go.sum` until slice 12 (`YSxFBW…`) was not the one `sum.golang.org` records (`dduJYI…`); the module now comes from proxy.golang.org with the sumdb hash |
| `golang.org/x/term` | v0.36.0 | BSD-3-Clause | `mmp-server` (`mmp-sign`) | Passphrase (and since slice 12 the YubiKey PIN and management key) from the terminal without echo, Windows and Linux. **Slice 12 (N350):** the earlier h1 hash (`e+GVEx…`) differed from `sum.golang.org` (`zMPR+a…`); fixed like `x/crypto` |
| `github.com/zalando/go-keyring` | v0.2.8 | MIT | `mmp-server` (`internal/signjournal`) | The OS key store copy of the `mmp-sign` journal head (HLD R186): Windows Credential Manager, Secret Service (Linux), Keychain (macOS) |
| `github.com/godbus/dbus/v5` | v5.2.2 | BSD-2-Clause | `mmp-server` (via go-keyring, Linux) | D-Bus client for the Secret Service; the only socket `mmp-sign` opens is the local session bus |
| `github.com/danieljoos/wincred` | v1.2.3 | MIT | `mmp-server` (via go-keyring, Windows) | Credential Manager API (`CredWriteW`/`CredReadW`) |
| `github.com/go-webauthn/webauthn` | v0.15.0 | BSD-3-Clause | `mmp-server` (`internal/authn`) | Approver registration: attestation verification (packed, tpm, fido-u2f, apple, android-key, none), LLD Server 8.1, 8.4 (slice 2b). v0.15.0 is the newest release for Go 1.24 and x/crypto v0.43.0; its dependencies below were checked against its `go.sum` |
| `github.com/fxamacker/cbor/v2` | v2.9.0 | MIT | `mmp-server` (via go-webauthn) | CBOR decoding of attestation objects |
| `github.com/x448/float16` | v0.8.4 | MIT | `mmp-server` (via cbor) | |
| `github.com/go-webauthn/x` | v0.1.26 | BSD-3-Clause | `mmp-server` (via go-webauthn) | Helpers (revoke lists, encoding) |
| `github.com/google/go-tpm` | v0.9.6 | Apache-2.0 | `mmp-server` (via go-webauthn) | TPM attestation statements |
| `github.com/golang-jwt/jwt/v5` | v5.3.0 | MIT | `mmp-server` (via go-webauthn) | MDS3 blob parsing (not used: no MDS) |
| `github.com/go-viper/mapstructure/v2` | v2.4.0 | MIT | `mmp-server` (via go-webauthn) | |
| `github.com/google/uuid` | v1.6.0 | BSD-3-Clause | `mmp-server` (via go-webauthn) | |
| `github.com/coreos/go-oidc/v3` | v3.17.0 | Apache-2.0 | `mmp-server` (`internal/oidc`) | OIDC discovery, JWKS and ID token verification (signature, issuer, audience, expiry), slice 11b. v3.17.0 is the newest release for Go 1.24 (v3.18 needs 1.25) |
| `github.com/go-piv/piv-go/v2` | v2.5.0 | Apache-2.0 (its `third_party/rsa` is BSD-3-Clause, from Go) | `mmp-server` (`internal/yubikey`, `mmp-sign`) | The YubiKey backend of `mmp-sign` (slice 12, N344): PIV over PC/SC, Ed25519 keys generated on the YubiKey (firmware 5.7+), GET METADATA for the slot policy, attestation against Yubico's roots. Windows: `winscard.dll` by lazy DLL calls, no cgo. Linux: cgo with libpcsclite (build tag `pcsc`); without the tag `mmp-sign` has no YubiKey support. v2.5.0 is the newest release for Go 1.24 (v2.6.0 needs Go 1.25 and x/crypto v0.50.0) and has no dependencies; Apache-2.0 is compatible with AGPL-3.0-only (as go-oidc, go-tpm). h1 hash from `sum.golang.org` |
| `github.com/ebfe/scard` | v0.0.0-20241214075232-7af069cabc25 | BSD-2-Clause | `mmp-server` (`internal/openpgpcard`, `mmp-sign`) | PC/SC for the OpenPGP card backend of `mmp-sign` (N359): list readers, connect, transactions, transmit APDUs. Windows: `winscard.dll` by lazy DLL calls, no cgo. Linux: cgo with libpcsclite, compiled only with the build tag `pcsc` (as piv-go). No dependencies. The OpenPGP application itself (SELECT, GET DATA, VERIFY, CHANGE REFERENCE DATA, PUT DATA, GENERATE ASYMMETRIC KEY PAIR, PSO: COMPUTE DIGITAL SIGNATURE) is `mmp-server/internal/openpgpcard`, about 500 lines. `cunicu.li/go-openpgp-card` v0.3.11 (Apache-2.0) was evaluated and not used: its EdDSA `Sign` accepts only 32, 48 or 64 bytes (a GnuPG digest), while `mmp-sign` signs the whole signing input (PureEd25519), and it brings `cunicu.li/go-iso7816` and testify. Its recorded YubiKey 5.4.3 APDU exchanges (Apache-2.0, Steffen Vogel) are test data in `internal/openpgpcard/testdata`, with attribution. Module fetched from proxy.golang.org on the admin workstation; h1 hashes match `sum.golang.org` |
| `github.com/go-jose/go-jose/v4` | v4.1.9 | Apache-2.0 | `mmp-server` (via go-oidc) | JWS/JWK |
| `golang.org/x/oauth2` | v0.35.0 | BSD-3-Clause | `mmp-server` (`internal/oidc`) | Authorization code with PKCE (S256), client credentials for the group sync. v0.35.0 is the newest for Go 1.24. `golang.org` isn't reachable from the CI container: the module zip is built from the `golang/oauth2` GitHub tag; the same method reproduces v0.38.0's h1 hash in `grafana/grafana`'s and `google/go-github`'s `go.sum` |

**Browser library (vendored, slice 11a):** htmx 2.0.4 (`htmx.org` on npm, 0BSD), `mmp-server/internal/gui/static/htmx.min.js`
with its license next to it (sha256 `e209dda5…b447`). It runs under the GUI's CSP with `allowEval` and the injected
indicator styles off (LLD Server 12.2).

**Module source (slice 12, N350):** the CI container can't reach proxy.golang.org; the module zips were fetched on
the admin workstation from proxy.golang.org into a GOPROXY directory and every h1 hash was compared with `sum.golang.org`'s
lookup (all 22 modules); `go mod verify` passes.

**C library (Linux `mmp-sign` with YubiKey only, tag `pcsc`):** libpcsclite (pcsc-lite, BSD-3-Clause), through cgo;
`libpcsclite-dev` at build time and `pcscd` at run time. Not built in CI (no libpcsclite-dev there).

**C library (Linux `mmp-approve` only, tag `fido2`):** libfido2 1.x (Yubico, BSD-2-Clause), linked dynamically
through cgo; `libfido2-dev` at build time, `libfido2-1` at run time (the slice-2b build notes). It pulls libcbor (MIT),
OpenSSL 3 (Apache-2.0) and libudev (LGPL-2.1+) from the distribution.

LLD Client 1.1 names `modernc.org/sqlite` (BSD-3-Clause). Slice 1 uses `github.com/ncruces/go-sqlite3` instead: also
pure Go and with a compatible license, and fetchable in the CI container, where `modernc.org` and GitLab aren't
reachable. Both are `database/sql` drivers, so switching back is a change of one import and the DSN in
`executor/store`.

LLD Client 1.1 also names `github.com/Microsoft/go-winio` (named pipes) and `github.com/google/certtostore` (CNG TLS
key). Slice 3a uses neither: the one byte-mode pipe is overlapped I/O on `x/sys/windows` (`internal/winpipe`), and the
agent's TLS key is still a file (backlog N173, kept open in slice 5). Neither module is reachable from the CI container either.

**Packaging tools (slice 7, `packaging/build.sh`; build host only, nothing is linked into MMP):** dpkg-deb (dpkg,
GPL-2.0+), debsigs (GPL-2.0+), rpmbuild and rpmsign (rpm, GPL-2.0+), msitools `wixl` and `msibuild` (LGPL-2.1+) and
osslsigncode (GPL-3.0+), all from the Ubuntu archive. Their output (the packages) carries only MMP's own files, so
their licenses don't reach it. WiX (MS-RL; v6 binaries under the Open Source Maintenance Fee terms) isn't needed: wixl
builds the MSI. nfpm (MIT) was the first choice, but Go modules outside the CI container's module cache can't be
fetched here (backlog N238).
