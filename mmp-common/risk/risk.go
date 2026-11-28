// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package risk computes a task's effective risk (LLD Common 7.1, with V5: the exception only applies to
// scripts that run as root/SYSTEM).
package risk

import "mmp/common/refusal"

type Level string

const (
	ReadOnly   Level = "read-only"
	Change     Level = "change"
	Privileged Level = "privileged"
)

var order = map[Level]int{ReadOnly: 0, Change: 1, Privileged: 2}

// BuiltinMinimum is the built-in action floor table.
var BuiltinMinimum = map[string]Level{
	"inventory.collect": ReadOnly, "wua.scan": ReadOnly, "pkg.list_updates": ReadOnly, "logs.collect": ReadOnly,
	"health.collect": ReadOnly, "service.restart": Change, "wua.install": Change, "pkg.upgrade": Change,
	"system.reboot": Change, "client.update": Privileged, "pkg.install": Privileged, "pkg.remove": Privileged,
	"repo.add": Privileged, "winget.upgrade": Privileged,
}

type Task struct {
	Kind        string // "builtin" or "script"
	Action      string // builtin action
	Declared    Level
	RunAs       string // "system" or "mmp-ro"
	Network     string // "" or "none" means no network
	Reboot      string // "" or "never" means no reboot
	PolicyFloor Level
	History     Level // highest risk this task digest ran at before
	// SandboxRestricted: the task asks for the restricted root profile; SandboxEnforceable: the client
	// reported the profile as verified by its self-test.
	SandboxRestricted, SandboxEnforceable bool
	Exception                             bool // a risk exception in policy covers this task digest
}

// Higher returns the higher of two levels; an empty b is ignored.
func Higher(a, b Level) Level {
	if b == "" || order[a] >= order[b] {
		return a
	}
	return b
}

func Valid(l Level) bool { _, ok := order[l]; return ok }

// Effective returns the effective risk, or E_TASK_INVALID.
func Effective(t Task) (Level, refusal.Code) {
	if !Valid(t.Declared) || t.PolicyFloor != "" && !Valid(t.PolicyFloor) || t.History != "" && !Valid(t.History) {
		return "", refusal.TaskInvalid
	}
	if t.Kind == "script" && t.RunAs == "system" && t.Declared == ReadOnly {
		return "", refusal.TaskInvalid
	}
	if !(t.Kind == "script" && t.RunAs == "system") {
		t.Exception = false
	}
	var minimum Level
	switch t.Kind {
	case "builtin":
		m, ok := BuiltinMinimum[t.Action]
		if !ok {
			return "", refusal.TaskInvalid
		}
		minimum = m
	case "script":
		minimum = ReadOnly
		if t.RunAs == "system" {
			switch {
			case t.Exception, t.SandboxRestricted && t.SandboxEnforceable:
				minimum = Change
			default:
				minimum = Privileged
			}
		}
		if t.Network != "" && t.Network != "none" || t.Reboot != "" && t.Reboot != "never" {
			minimum = Privileged
		}
	default:
		return "", refusal.TaskInvalid
	}
	r := Higher(Higher(t.Declared, minimum), t.PolicyFloor)
	if !t.Exception {
		r = Higher(r, t.History)
	}
	return r, refusal.OK
}
