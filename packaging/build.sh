#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Builds the client packages (LLD Client 2.3; slice 7) on a Linux build host with Go, dpkg-deb, debsigs, rpmbuild,
# rpmsign, msitools (wixl, msibuild) and osslsigncode:
#
#   VERSION=0.7.0 SECURITY_VERSION=1 GPG_KEY=<key id> CODESIGN_CERT=cert.pem CODESIGN_KEY=key.pem OUT=dist packaging/build.sh [--broken]
#
#   dist/mmp-client_<v>_amd64.deb   signed with debsigs (origin), GPG_KEY
#   dist/mmp-client-<v>.x86_64.rpm  signed with rpmsign, GPG_KEY
#   dist/mmp-client-<v>-x64.msi     Authenticode (the .exe files inside too), CODESIGN_CERT/CODESIGN_KEY
#   dist/SHA256SUMS
#
# Without GPG_KEY or CODESIGN_CERT the packages stay unsigned. --broken builds a LAB-ONLY executor that stops at
# once (the watchdog test). Go binaries are reproducible (-trimpath, empty build ID).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
V=${VERSION:?VERSION}
S=${SECURITY_VERSION:-1}
OUT=${OUT:-$ROOT/dist}
BROKEN=
[ "${1:-}" = "--broken" ] && BROKEN=1
# SemVer x.y.z or x.y.z-PRE (N368: e.g. 0.15.0-alpha.1). The binaries and the VERSION file carry it as is; deb and
# rpm write the pre-release with "~" so it sorts before x.y.z; the MSI ProductVersion can only be x.y.z, the full
# version goes to its description and to setup --version.
case "$V" in
  *[!0-9A-Za-z.-]* | -* | *-) echo "VERSION must be x.y.z or x.y.z-PRE" >&2; exit 2 ;;
esac
MSIV=${V%%-*}
case "$MSIV" in *[!0-9.]* | "") echo "VERSION must start with a numeric x.y.z" >&2; exit 2 ;; esac
PKGV=$(echo "$V" | sed 's/-/~/')
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$OUT"
LD="-buildid= -X mmp/common/version.Product=$V -X mmp/client/executor.SecurityVersion=$S" # N300: one product version
[ -n "$BROKEN" ] && LD="$LD -X mmp/client/executor.Broken=1"

echo "== binaries $V (security version $S)${BROKEN:+, BROKEN LAB BUILD}"
(cd "$ROOT/mmp-client" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$LD" -o "$W/linux/" ./cmd/mmp-executor ./cmd/mmp-agent ./cmd/mmp-egress)
(cd "$ROOT/mmp-client" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$LD" -o "$W/win/" ./cmd/mmp-executor ./cmd/mmp-agent)

stage_linux() { # $1 = root
  install -d "$1/usr/lib/mmp" "$1/usr/lib/systemd/system" "$1/usr/lib/modules-load.d" "$1/usr/sbin" "$1/usr/share/doc/mmp-client"
  install -m 0755 "$W/linux/mmp-executor" "$W/linux/mmp-agent" "$W/linux/mmp-egress" "$1/usr/lib/mmp/"
  echo "$V $S" > "$1/usr/lib/mmp/VERSION"
  for u in mmp-executor.service mmp-agent.service mmp-egress.service mmp-watchdog.service mmp-watchdog.timer; do
    install -m 0644 "$ROOT/packaging/linux/$u" "$1/usr/lib/systemd/system/$u"
  done
  install -m 0644 "$ROOT/packaging/linux/mmp-egress-modules.conf" "$1/usr/lib/modules-load.d/mmp-egress.conf"
  install -m 0755 "$ROOT/packaging/linux/mmp-client-setup" "$1/usr/sbin/mmp-client-setup"
  install -d "$1/etc/needrestart/conf.d"
  install -m 0644 "$ROOT/packaging/linux/mmp-needrestart.conf" "$1/etc/needrestart/conf.d/mmp-client.conf"
  install -m 0644 "$ROOT/LICENSE" "$1/usr/share/doc/mmp-client/copyright"
}

echo "== deb"
D="$W/deb"
stage_linux "$D"
install -d "$D/DEBIAN"
cat > "$D/DEBIAN/control" <<CTL
Package: mmp-client
Version: $PKGV
Architecture: amd64
Maintainer: ManageMyPrem <https://github.com/OldNGrumpy/ManageMyPrem>
Section: admin
Priority: optional
Depends: systemd
Description: ManageMyPrem client (agent, executor, egress proxy)
 Pull-only remote management client. Install with mmp-client-setup --package.
CTL
echo /etc/needrestart/conf.d/mmp-client.conf > "$D/DEBIAN/conffiles"
install -m 0755 "$ROOT/packaging/linux/postinst.sh" "$D/DEBIAN/postinst"
install -m 0755 "$ROOT/packaging/linux/prerm.sh" "$D/DEBIAN/prerm"
install -m 0755 "$ROOT/packaging/linux/postrm.sh" "$D/DEBIAN/postrm"
DEB="$OUT/mmp-client_${V}_amd64.deb"
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0} dpkg-deb --root-owner-group -Zxz -b "$D" "$DEB" >/dev/null
[ -n "${GPG_KEY:-}" ] && debsigs --sign=origin -k "$GPG_KEY" "$DEB"

echo "== rpm"
R="$W/rpm"
mkdir -p "$R/SPECS" "$R/BUILDROOT" "$R/RPMS"
stage_linux "$W/rpmroot"
cat > "$R/SPECS/mmp-client.spec" <<SPEC
Name: mmp-client
Version: $PKGV
Release: 1
Summary: ManageMyPrem client (agent, executor, egress proxy)
License: AGPL-3.0-only
URL: https://github.com/OldNGrumpy/ManageMyPrem
BuildArch: x86_64
Requires: systemd
%description
Pull-only remote management client. Install with mmp-client-setup --package.
%install
cp -a $W/rpmroot/. %{buildroot}/
%files
/usr/lib/mmp
/usr/lib/systemd/system/mmp-executor.service
/usr/lib/systemd/system/mmp-agent.service
/usr/lib/systemd/system/mmp-egress.service
/usr/lib/systemd/system/mmp-watchdog.service
/usr/lib/systemd/system/mmp-watchdog.timer
/usr/lib/modules-load.d/mmp-egress.conf
/usr/sbin/mmp-client-setup
%dir /etc/needrestart
%dir /etc/needrestart/conf.d
%config(noreplace) /etc/needrestart/conf.d/mmp-client.conf
%doc /usr/share/doc/mmp-client/copyright
%post
$(sed -n '/^set -e/,$p' "$ROOT/packaging/linux/postinst.sh")
%preun
$(sed -n '/^case/,$p' "$ROOT/packaging/linux/prerm.sh")
SPEC
rpmbuild --quiet -bb --define "_topdir $R" --define "_build_id_links none" "$R/SPECS/mmp-client.spec"
RPM="$OUT/mmp-client-$V-1.x86_64.rpm"
cp "$R/RPMS/x86_64/mmp-client-$PKGV-1.x86_64.rpm" "$RPM"
[ -n "${GPG_KEY:-}" ] && rpmsign --define "_gpg_name $GPG_KEY" --addsign "$RPM" >/dev/null

echo "== msi"
if [ -n "${CODESIGN_CERT:-}" ]; then
  for f in mmp-executor.exe mmp-agent.exe; do
    osslsigncode sign -certs "$CODESIGN_CERT" -key "$CODESIGN_KEY" -h sha256 -n "MMP Client" -i https://github.com/OldNGrumpy/ManageMyPrem \
      -in "$W/win/$f" -out "$W/win/$f.signed" >/dev/null && mv "$W/win/$f.signed" "$W/win/$f"
  done
fi
sed -e "s/@VERSION@/$MSIV/g; s/@PRODUCT@/$V/g; s/@SECVER@/$S/; s|@WIN@|$W/win|; s|@ROOT@|$ROOT|" "$ROOT/packaging/windows/mmp-client.wxs" > "$W/mmp-client.wxs"
MSI="$OUT/mmp-client-$V-x64.msi"
wixl -a x64 -o "$MSI" "$W/mmp-client.wxs"
# wixl ignores Secure="yes": the public properties the deferred setup needs go to SecureCustomProperties here.
# MMPSetup's command line carries ENROLLTOKEN: msidbCustomActionTypeHideTarget (0x2000) keeps it out of the MSI log.
msibuild "$MSI" -q "UPDATE \`CustomAction\` SET \`Type\` = 11282 WHERE \`Action\` = 'MMPSetup'"
msibuild "$MSI" -q "UPDATE \`Property\` SET \`Value\` = 'MMPOTHERVERSION;TRUSTFILE;ENROLLTOKEN;CAFINGERPRINT;REENROLL;MMPKEEPSTATE' WHERE \`Property\` = 'SecureCustomProperties'"
if [ -n "${CODESIGN_CERT:-}" ]; then
  osslsigncode sign -certs "$CODESIGN_CERT" -key "$CODESIGN_KEY" -h sha256 -n "MMP Client $V" -i https://github.com/OldNGrumpy/ManageMyPrem \
    -in "$MSI" -out "$MSI.signed" >/dev/null && mv "$MSI.signed" "$MSI"
fi

(cd "$OUT" && sha256sum "$(basename "$DEB")" "$(basename "$RPM")" "$(basename "$MSI")" > SHA256SUMS.tmp && cat SHA256SUMS.tmp >> SHA256SUMS && rm SHA256SUMS.tmp)
echo "== done: $OUT"
cat "$OUT/SHA256SUMS"
