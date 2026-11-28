// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package winspec

import (
	"bytes"
	"strings"
	"testing"

	"mmp/common/canon"
)

func TestScriptAndArgs(t *testing.T) {
	s := Script("Write-Output 'hej'\n")
	if !bytes.HasPrefix(s, []byte{0xEF, 0xBB, 0xBF, '$', 'E'}) || !bytes.HasSuffix(s, []byte("Write-Output 'hej'\n")) {
		t.Fatalf("script: %q", s)
	}
	for _, l := range []string{"$ErrorActionPreference = 'Stop'", "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)",
		"$OutputEncoding = [Console]::OutputEncoding", "$MMP = [Console]::In.ReadToEnd() | ConvertFrom-Json"} {
		if !bytes.Contains(s, []byte(l+"\r\n")) {
			t.Errorf("preamble lacks %q", l)
		}
	}
	if got := PowerShellPath(`C:\Windows\`); got != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Fatal(got)
	}
	if strings.Join(PowerShellArgs, " ") != "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File" {
		t.Fatal(PowerShellArgs)
	}
}

func TestEnv(t *testing.T) {
	env := Env(map[string]string{"MMP_JOB_ID": "j", "MMP_RUN_ID": "r", "MMP_TASK_ID": "t", "MMP_P_NAME": "x", "SECRET": "no"},
		`C:\Windows`, `C:\Windows\system32;C:\Windows`, DefaultPathExt, `D:\run`, `D:\run\tmp`, `D:\run\result.json`)
	want := []string{`MMP_JOB_ID=j`, `MMP_RESULT=D:\run\result.json`, `MMP_RUN_ID=r`, `MMP_TASK_ID=t`, `MMP_WORKDIR=D:\run`,
		`PATH=C:\Windows\system32;C:\Windows`, `PATHEXT=` + DefaultPathExt, `SystemRoot=C:\Windows`, `TEMP=D:\run\tmp`, `TMP=D:\run\tmp`}
	if strings.Join(env, "\n") != strings.Join(want, "\n") {
		t.Fatalf("env:\n%s", strings.Join(env, "\n"))
	}
	if got := ExpandSystemRoot(`%SystemRoot%\system32;%SYSTEMROOT%;C:\x`, `C:\Windows`); got != `C:\Windows\system32;C:\Windows;C:\x` {
		t.Fatal(got)
	}
}

func TestSDDL(t *testing.T) {
	if got := RunDirSDDL("S-1-5-5-0-123"); got != "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-5-0-123)(A;OICI;0x100000;;;OW)S:(ML;OICI;NW;;;LW)" {
		t.Fatal(got)
	}
	if got := DefaultDACL("S-1-5-5-0-123"); got != "D:(A;;GA;;;SY)(A;;GA;;;S-1-5-5-0-123)(A;;0x101000;;;OW)" {
		t.Fatal(got)
	}
}

func TestFirewallRule(t *testing.T) {
	ro := "S-1-5-21-1-2-3-1001"
	for _, c := range []struct {
		name, v          string
		svcOut, svcIn, u bool
	}{
		{"executor out", "v2.33|Action=Block|Active=TRUE|Dir=Out|Svc=MMPExecutor|Name=MMP executor outbound|", true, false, false},
		{"executor in", "v2.33|Action=Block|Active=TRUE|Dir=In|Svc=mmpexecutor|Name=x|", false, true, false},
		{"disabled", "v2.33|Action=Block|Active=FALSE|Dir=Out|Svc=MMPExecutor|", false, false, false},
		{"allow", "v2.33|Action=Allow|Active=TRUE|Dir=Out|Svc=MMPExecutor|", false, false, false},
		{"one address only", "v2.33|Action=Block|Active=TRUE|Dir=Out|RA4=192.0.2.193|Svc=MMPExecutor|", false, false, false},
		{"other service", "v2.33|Action=Block|Active=TRUE|Dir=Out|Svc=MMPAgent|", false, false, false},
		{"mmp-ro", "v2.33|Action=Block|Active=TRUE|Dir=Out|LUAuth=O:LSD:(A;;CC;;;" + ro + ")|Name=x|", false, false, true},
		{"other user", "v2.33|Action=Block|Active=TRUE|Dir=Out|LUAuth=O:LSD:(A;;CC;;;S-1-5-21-1-2-3-10011)|", false, false, false},
	} {
		r := ParseFirewallRule(c.v)
		if r.BlocksService("Out", "MMPExecutor") != c.svcOut || r.BlocksService("In", "MMPExecutor") != c.svcIn || r.BlocksUser(ro) != c.u {
			t.Errorf("%s: out %v in %v user %v", c.name, r.BlocksService("Out", "MMPExecutor"), r.BlocksService("In", "MMPExecutor"), r.BlocksUser(ro))
		}
	}
}

func TestServiceSID(t *testing.T) {
	// Well-known: NT SERVICE\TrustedInstaller.
	if got := ServiceSID("TrustedInstaller"); got != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
		t.Fatal(got)
	}
	if ServiceSID("mmpagent") != ServiceSID("MMPAgent") {
		t.Fatal("derivation is case-sensitive")
	}
}

func TestCapture(t *testing.T) {
	c := &Capture{Half: 4}
	c.Write([]byte("ab"))
	if string(c.Bytes()) != "ab" {
		t.Fatal(string(c.Bytes()))
	}
	c.Write([]byte("cdefg"))
	if string(c.Bytes()) != "abcdefg" {
		t.Fatal(string(c.Bytes()))
	}
	for _, s := range []string{"hij", "klmnop", "q"} {
		c.Write([]byte(s))
	}
	if got := string(c.Bytes()); got != "abcdnopq" || c.Total() != 17 {
		t.Fatalf("%q %d", got, c.Total())
	}
}

// N176: one leading UTF-8 BOM is stripped before the strict parse; everything else stays strict.
func TestStripResultBOM(t *testing.T) {
	// The bytes Windows PowerShell 5.1 writes for: '{"summary":"hej"}' | Set-Content -Encoding UTF8 $env:MMP_RESULT
	setContent := append([]byte{0xEF, 0xBB, 0xBF}, []byte("{\"summary\":\"hej\"}\r\n")...)
	if _, err := canon.Parse(setContent); err == nil {
		t.Fatal("the strict parse accepts a BOM by itself; the strip would be pointless")
	}
	v, err := canon.Parse(StripResultBOM(setContent))
	if m, ok := v.(map[string]any); err != nil || !ok || m["summary"] != "hej" {
		t.Fatalf("Set-Content -Encoding UTF8 output after the strip: %v %v", v, err)
	}
	plain := []byte(`{"a":1}`)
	if !bytes.Equal(StripResultBOM(plain), plain) {
		t.Fatal("a file without BOM changed")
	}
	for name, b := range map[string][]byte{
		"two BOMs":     append([]byte{0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF}, plain...),
		"UTF-16LE BOM": append([]byte{0xFF, 0xFE}, '{', 0, '}', 0),
		"UTF-16BE BOM": append([]byte{0xFE, 0xFF}, 0, '{', 0, '}'),
		"BOM only":     {0xEF, 0xBB, 0xBF},
		"partial BOM":  append([]byte{0xEF, 0xBB}, plain...),
	} {
		got := StripResultBOM(b)
		if len(got) == 0 {
			t.Errorf("%s: became empty (would read as no result instead of invalid_json)", name)
		}
		if _, err := canon.Parse(got); err == nil {
			t.Errorf("%s: parses after the strip", name)
		}
	}
	if ResultReadExtra != 3 {
		t.Fatal(ResultReadExtra)
	}
}
