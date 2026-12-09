// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package collect

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mmp/client/executor/sign"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/schema"
)

const dpkgFixture = "install ok installed\tbash\t5.2.21-2ubuntu4\tamd64\n" +
	"install ok installed\tlibc6\t2.39-0ubuntu8.3\tamd64\n" +
	"install ok installed\tlibc6\t2.39-0ubuntu8.3\ti386\n" +
	"deinstall ok config-files\told-tool\t1.0-1\tamd64\n" +
	"install ok half-installed\tbroken\t2.0-1\tamd64\n" +
	"hold ok installed\tlinux-image-6.8.0-41-generic\t6.8.0-41.41\tamd64\n" +
	"install ok installed\ttzdata\t2024a-3ubuntu1.1\tall\n" +
	"install ok installed\tbash\t5.2.21-2ubuntu4\tamd64\n" + // a duplicate line
	"install ok installed\tbad name\t1.0\tamd64\n" +
	"garbage line\n"

func TestParseDpkg(t *testing.T) {
	items, truncated, dropped := packageList(parseDpkg(dpkgFixture))
	want := []any{
		map[string]any{"name": "bash", "version": "5.2.21-2ubuntu4", "arch": "amd64"},
		map[string]any{"name": "libc6", "version": "2.39-0ubuntu8.3", "arch": "amd64"},
		map[string]any{"name": "libc6", "version": "2.39-0ubuntu8.3", "arch": "i386"},
		map[string]any{"name": "linux-image-6.8.0-41-generic", "version": "6.8.0-41.41", "arch": "amd64"},
		map[string]any{"name": "tzdata", "version": "2024a-3ubuntu1.1", "arch": "all"},
	}
	if !reflect.DeepEqual(items, want) || truncated || dropped != 1 {
		t.Fatalf("got %v %v %d", items, truncated, dropped)
	}
}

func TestParseRPM(t *testing.T) {
	out := "NetworkManager\t1\t1.46.0-26.el9_4\tx86_64\n" +
		"bash\t(none)\t5.1.8-9.el9\tx86_64\n" +
		"gpg-pubkey\t(none)\tfd431d51-4ae0493b\t(none)\n" +
		"kernel-core\t(none)\t5.14.0-427.13.1.el9_4\tx86_64\n" +
		"kernel-core\t(none)\t5.14.0-362.8.1.el9_3\tx86_64\n" +
		"tzdata\t0\t2024a-1.el9\tnoarch\n" +
		"odd\t(none)\t1.0-1\t(none)\n"
	items, _, _ := packageList(parseRPM(out))
	var got []string
	for _, it := range items {
		m := it.(map[string]any)
		got = append(got, m["name"].(string)+" "+m["version"].(string)+" "+m["arch"].(string))
	}
	want := []string{"NetworkManager 1:1.46.0-26.el9_4 x86_64", "bash 5.1.8-9.el9 x86_64",
		"kernel-core 5.14.0-362.8.1.el9_3 x86_64", "kernel-core 5.14.0-427.13.1.el9_4 x86_64", "odd 1.0-1 none", "tzdata 2024a-1.el9 noarch"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestPackageCap(t *testing.T) {
	var ps []Package
	for i := range schema.SoftwareMaxPackages + 5 {
		ps = append(ps, Package{Name: fmt.Sprintf("p%05d", i), Version: "1.0", Arch: "amd64"})
	}
	items, truncated, _ := packageList(ps)
	if len(items) != schema.SoftwareMaxPackages || !truncated || items[0].(map[string]any)["name"] != "p00000" {
		t.Fatalf("%d %v", len(items), truncated)
	}
}

func TestPrograms(t *testing.T) {
	raw := []RawProgram{
		{DisplayName: "7-Zip 24.08 (x64)", DisplayVersion: "24.08", Publisher: "Igor Pavlov", Source: "hklm"},
		{DisplayName: "  Notepad++\t(64-bit)  ", DisplayVersion: "8.6.9", InstallDate: "2024-07-01", Source: "hklm"},
		{DisplayName: "Microsoft Visual C++ 2015-2022 Redistributable (x86)", DisplayVersion: "14.40.33810.0", Publisher: "Microsoft Corporation",
			InstallDate: "20240611", Source: "hklm_wow6432"},
		{DisplayName: "Microsoft Visual C++ 2015-2022 Redistributable (x86)", DisplayVersion: "14.40.33810.0", Publisher: "Microsoft Corporation",
			Source: "hklm"}, // same name in the other view: kept
		{DisplayName: "7-Zip 24.08 (x64)", DisplayVersion: "24.08", Publisher: "Igor Pavlov", Source: "hklm"}, // duplicate
		{DisplayName: "", DisplayVersion: "1.0", Source: "hklm"},                                               // no DisplayName
		{DisplayName: "Some Runtime Component", SystemComponent: true, Source: "hklm"},
		{DisplayName: "Security Update for Office (KB1234)", ParentKeyName: "Office16.PROPLUS", Source: "hklm"},
		{DisplayName: strings.Repeat("å", 200), InstallDate: "6/11/2024", Source: "hklm"},
	}
	items, truncated := programList(raw)
	want := []any{
		map[string]any{"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov", "source": "hklm"},
		map[string]any{"name": "Microsoft Visual C++ 2015-2022 Redistributable (x86)", "version": "14.40.33810.0",
			"publisher": "Microsoft Corporation", "source": "hklm"},
		map[string]any{"name": "Microsoft Visual C++ 2015-2022 Redistributable (x86)", "version": "14.40.33810.0",
			"publisher": "Microsoft Corporation", "install_date": "20240611", "source": "hklm_wow6432"},
		map[string]any{"name": "Notepad++ (64-bit)", "version": "8.6.9", "install_date": "20240701", "source": "hklm"},
		map[string]any{"name": strings.Repeat("å", 128), "source": "hklm"}, // cut at 256 bytes on a code point
	}
	if truncated || !reflect.DeepEqual(items, want) {
		b, _ := json.MarshalIndent(items, "", " ")
		t.Fatalf("got %s", b)
	}
	if got := cleanText("aåå", 4); got != "aå" {
		t.Fatalf("cleanText cut %q", got)
	}
	var many []RawProgram
	for i := range schema.SoftwareMaxPrograms + 1 {
		many = append(many, RawProgram{DisplayName: fmt.Sprintf("App %05d", i), Source: "hklm"})
	}
	if items, truncated := programList(many); len(items) != schema.SoftwareMaxPrograms || !truncated {
		t.Fatalf("cap: %d %v", len(items), truncated)
	}
}

// realisticPackages is a Debian-like desktop of n packages: names, versions and architectures of typical lengths.
func realisticPackages(n int) []Package {
	stems := []string{"libgtk-3-common", "python3-cryptography", "fonts-dejavu-core", "libreoffice-calc", "gir1.2-gnomedesktop-3.0",
		"linux-modules-extra-6.8.0-41-generic", "libqt5widgets5t64", "xserver-xorg-video-intel", "gstreamer1.0-plugins-good", "openssh-client"}
	vers := []string{"3.24.41-4ubuntu1.1", "41.0.7-4ubuntu0.1", "2.37-8", "4:24.2.5-0ubuntu0.24.04.2", "6.8.0-41.41", "1:9.6p1-3ubuntu13.5"}
	var ps []Package
	for i := range n {
		arch := "amd64"
		if i%4 == 0 {
			arch = "all"
		}
		ps = append(ps, Package{Name: fmt.Sprintf("%s-%d", stems[i%len(stems)], i), Version: vers[i%len(vers)], Arch: arch})
	}
	return ps
}

// TestSoftwareInventorySize: a signed INVENTORY with 2,500 realistic packages passes the schema and how big it is
// against the 8 MiB limit; fitInventory halves an oversized list and marks it truncated.
func TestSoftwareInventorySize(t *testing.T) {
	inst := ids.NewUUIDv7()
	key, err := sign.LoadOrCreate(filepath.Join(t.TempDir(), "executor.key"), inst)
	if err != nil {
		t.Fatal(err)
	}
	items, truncated, _ := packageList(realisticPackages(2500))
	sec := map[string]any{"os": map[string]any{"family": "linux", "id": "ubuntu", "version": "24.04", "kernel": "6.8.0-41-generic"},
		"reboot_pending": map[string]any{"pending": false, "sources": []any{}}, "packages": items, "packages_truncated": truncated}
	inv := payload.Inventory{DeviceID: ids.NewUUIDv7(), Seq: 1, Kind: "full", CollectedAt: 1763450000, Boot: payload.Boot{ID: "b", Time: 1}}
	signer := func(s map[string]any) ([]byte, error) { inv.Sections = s; return key.Sign("INVENTORY", inv) }
	env, err := fitInventory(sec, signer)
	if err != nil {
		t.Fatal(err)
	}
	o, code, err := envelope.Open(env, inst)
	if code != refusal.OK {
		t.Fatal(err)
	}
	if code, path, err := schema.Validate("INVENTORY", o.PayloadBytes); code != refusal.OK {
		t.Fatalf("%s %s %v", code, path, err)
	}
	t.Logf("2,500 packages: payload %d bytes, envelope %d bytes (limit %d, %.1f%%)", len(o.PayloadBytes), len(env),
		envelope.Limit("INVENTORY"), 100*float64(len(env))/float64(envelope.Limit("INVENTORY")))
	if len(env) > 400<<10 {
		t.Fatalf("2,500 packages take %d bytes", len(env))
	}
	// Over the limit: the list is halved until it fits.
	big := map[string]any{"packages": items}
	calls := 0
	_, err = fitInventory(big, func(s map[string]any) ([]byte, error) {
		calls++
		return make([]byte, len(s["packages"].([]any))*4000), nil // 2,500 × 4,000 > 8 MiB; 1,250 × 4,000 fits
	})
	if err != nil || calls != 2 || len(big["packages"].([]any)) != 1250 || big["packages_truncated"] != true {
		t.Fatalf("fit: %v %d %d %v", err, calls, len(big["packages"].([]any)), big["packages_truncated"])
	}
}
