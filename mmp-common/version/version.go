// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package version is the one product version of everything shipped together (N300): the server, mmp-admin,
// mmp-sign, mmp-approve and the client packages (agent, executor, egress). Builds set it with
// -ldflags "-X mmp/common/version.Product=x.y.z" (packaging/build.sh, packaging/build-server.sh); the envelope ver
// and the client's integer security_version are separate.
package version

// Dev is Product in a plain go build.
const Dev = "0.0.0-dev"

// Product is the SemVer product version; Dev in a plain go build.
var Product = Dev

// Repository is the source of this code (LLD Server 12.2 About, HLD R168); a release's source is its tag.
const Repository = "https://github.com/OldNGrumpy/ManageMyPrem"

// SourceURL is the repository tag of this version, or the repository itself for a development build.
func SourceURL() string {
	if Product == Dev {
		return Repository
	}
	return Repository + "/tree/v" + Product
}
