// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package winspec holds the OS-independent parts of the Windows runner (LLD Client 6.2–6.4), so the Linux CI can
// test them: the PowerShell script file with its fixed preamble and the environment block (Common 5.4.3), the
// security descriptors of 6.2, the firewall rule check of the self-test (6.4), the service SID derivation (5.9) and
// the head-and-tail capture of stdout/stderr.
package winspec

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
)

// PowerShellArgs are the fixed flags of Common 5.4.3; the script path follows -File.
var PowerShellArgs = []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"}

// PowerShellPath is the interpreter under %SystemRoot% (Common 5.4.3).
func PowerShellPath(systemRoot string) string {
	return strings.TrimRight(systemRoot, `\`) + `\System32\WindowsPowerShell\v1.0\powershell.exe`
}

// Preamble is the fixed PowerShell preamble of Common 5.4.3, versioned with that document, not part of the digest.
const Preamble = "$ErrorActionPreference = 'Stop'\r\n" +
	"[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)\r\n" +
	"$OutputEncoding = [Console]::OutputEncoding\r\n" +
	"$MMP = [Console]::In.ReadToEnd() | ConvertFrom-Json\r\n"

// Script is the script file: UTF-8 with BOM (Windows PowerShell 5.1 needs it for non-ASCII), the preamble, then the
// verified body unchanged.
func Script(body string) []byte {
	b := []byte{0xEF, 0xBB, 0xBF}
	b = append(b, Preamble...)
	return append(b, body...)
}

// Env is the task environment (Common 5.4.3), cleared and then exactly: PATH (the system default), TEMP and TMP (the
// run's temp directory), MMP_WORKDIR, MMP_RESULT and the MMP_JOB_ID/RUN_ID/TASK_ID from spec. MMP_P_* are bash/sh
// only and dropped here. SystemRoot and PATHEXT (the system defaults) are added: without SystemRoot Windows
// PowerShell and Go's process creation fail, without PATHEXT PowerShell can't start any .exe ("Cannot run a
// document in the middle of a pipeline", found in the lab). Common 5.4.3 lists neither (backlog N175).
func Env(spec map[string]string, systemRoot, path, pathext, workdir, tmp, result string) []string {
	env := map[string]string{"SystemRoot": systemRoot, "PATH": path, "PATHEXT": pathext, "TEMP": tmp, "TMP": tmp,
		"MMP_WORKDIR": workdir, "MMP_RESULT": result}
	for _, k := range []string{"MMP_JOB_ID", "MMP_RUN_ID", "MMP_TASK_ID"} {
		if v, ok := spec[k]; ok {
			env[k] = v
		}
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// DefaultPathExt is Windows' default PATHEXT, used when the machine value can't be read.
const DefaultPathExt = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"

// ExpandSystemRoot expands %SystemRoot% (any case) in a REG_EXPAND_SZ value such as the system Path.
func ExpandSystemRoot(s, systemRoot string) string {
	for {
		i := strings.Index(strings.ToLower(s), "%systemroot%")
		if i < 0 {
			return s
		}
		s = s[:i] + systemRoot + s[i+len("%systemroot%"):]
	}
}

// RunDirSDDL is an unprivileged run's directory (6.2 step 2, R157): SYSTEM and Administrators full, modify for this
// run's logon SID only, OWNER RIGHTS limited to SYNCHRONIZE, and a low integrity label.
func RunDirSDDL(logonSID string) string {
	return fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;%s)(A;OICI;0x100000;;;OW)S:(ML;OICI;NW;;;LW)", logonSID)
}

// DefaultDACL is the run token's default DACL (6.2 step 1): SYSTEM, this run, and for OWNER RIGHTS only
// SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION.
func DefaultDACL(logonSID string) string {
	return fmt.Sprintf("D:(A;;GA;;;SY)(A;;GA;;;%s)(A;;0x101000;;;OW)", logonSID)
}

// Firewall rule IDs the installer creates and the self-test looks for (LLD Client 2.2, 6.4).
const (
	RuleExecutorOut = "MMP-Executor-Block-Out"
	RuleExecutorIn  = "MMP-Executor-Block-In"
	RuleROOut       = "MMP-RO-Block-Out"
)

// FirewallRule is a rule as Windows stores it under
// HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules, e.g.
// "v2.33|Action=Block|Active=TRUE|Dir=Out|Svc=MMPExecutor|Name=...|". Keys may repeat (App, RA4, ...); the first
// value is kept, which is enough for the members checked here.
type FirewallRule map[string]string

// ParseFirewallRule parses the stored form.
func ParseFirewallRule(v string) FirewallRule {
	r := FirewallRule{}
	for _, f := range strings.Split(v, "|") {
		k, val, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		if _, dup := r[k]; !dup {
			r[k] = val
		}
	}
	return r
}

// BlocksService says whether the rule is an active block rule in direction dir ("Out" or "In") for service svc.
func (r FirewallRule) BlocksService(dir, svc string) bool {
	return r.activeBlock(dir) && strings.EqualFold(r["Svc"], svc)
}

// BlocksUser says whether the rule is an active outbound block rule scoped to the local user sid (the LUAuth
// descriptor of New-NetFirewallRule -LocalUser).
func (r FirewallRule) BlocksUser(sid string) bool {
	return r.activeBlock("Out") && sid != "" && strings.Contains(strings.ToUpper(r["LUAuth"]), ";"+strings.ToUpper(sid)+")")
}

func (r FirewallRule) activeBlock(dir string) bool {
	return strings.EqualFold(r["Active"], "TRUE") && strings.EqualFold(r["Action"], "Block") && strings.EqualFold(r["Dir"], dir) &&
		r["RA4"] == "" && r["RA6"] == "" && r["RPort"] == "" && r["Protocol"] == "" // every address, port and protocol
}

// ServiceSID derives the SID of NT SERVICE\<name>: S-1-5-80- followed by the SHA-1 of the upper-case name in
// UTF-16LE as five little-endian sub-authorities (LLD Client 5.9; verified against LookupAccountName in the PoC).
func ServiceSID(name string) string {
	u := utf16.Encode([]rune(strings.ToUpper(name)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	h := sha1.Sum(b)
	s := "S-1-5-80"
	for i := 0; i < 5; i++ {
		s += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(h[4*i:]))
	}
	return s
}

// Capture keeps the first and the last Half bytes written (head and tail), so a stream of any size reads as at most
// 2*Half bytes; the head-and-tail cap of 6.3 is applied to that later. It is safe for one writer and later readers.
type Capture struct {
	Half int

	mu    sync.Mutex
	head  []byte
	tail  []byte // ring buffer of the last Half bytes
	pos   int
	total int64
}

func (c *Capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(p)
	c.total += int64(n)
	if room := c.Half - len(c.head); room > 0 {
		k := min(room, len(p))
		c.head = append(c.head, p[:k]...)
		p = p[k:]
	}
	for len(p) > 0 {
		if len(c.tail) < c.Half {
			k := min(c.Half-len(c.tail), len(p))
			c.tail = append(c.tail, p[:k]...)
			p = p[k:]
			continue
		}
		k := min(c.Half-c.pos, len(p))
		copy(c.tail[c.pos:], p[:k])
		c.pos = (c.pos + k) % c.Half
		p = p[k:]
	}
	return n, nil
}

// Bytes is everything written if it fit in 2*Half, otherwise the head followed by the tail.
func (c *Capture) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := append([]byte{}, c.head...)
	if len(c.tail) < c.Half {
		return append(out, c.tail...)
	}
	out = append(out, c.tail[c.pos:]...)
	return append(out, c.tail[:c.pos]...)
}

// Total is the number of bytes written.
func (c *Capture) Total() int64 { c.mu.Lock(); defer c.mu.Unlock(); return c.total }

// utf8BOM is what Windows PowerShell 5.1 puts in front of a file written with Set-Content -Encoding UTF8 or Out-File.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// ResultReadExtra is how many bytes more than the result cap the Windows runner reads, so a file of exactly the cap
// plus one BOM isn't cut.
const ResultReadExtra = 3

// StripResultBOM removes exactly one leading UTF-8 BOM from result.json before the strict parse (N176, decided by
// 22 Nov; Windows only). Everything else stays strict: a second BOM, a UTF-16 BOM or other bytes are left in
// place and fail the parse as before, and a file that is only a BOM is left as it is (invalid_json, not "empty").
func StripResultBOM(b []byte) []byte {
	if len(b) > len(utf8BOM) && bytes.HasPrefix(b, utf8BOM) {
		return b[len(utf8BOM):]
	}
	return b
}
