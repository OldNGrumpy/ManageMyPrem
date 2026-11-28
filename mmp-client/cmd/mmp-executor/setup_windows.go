// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package main

import (
	_ "embed"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"mmp/client/internal/winsvc"
	"mmp/client/update"
)

//go:embed setup.ps1
var setupScript []byte

// setup is the MSI's custom actions (slice 7, LLD Client 2.3): the embedded setup.ps1 run by Windows PowerShell 5.1
// as SYSTEM. Its output goes to C:\ProgramData\MMP\logs\setup.log when that exists and to stdout.
func setup(args []string) int {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	mode := fs.String("mode", "", "install|stop|uninstall")
	trustFile := fs.String("trustfile", "", "TRUSTFILE")
	token := fs.String("token", "", "ENROLLTOKEN")
	pin := fs.String("ca-fingerprint", "", "CAFINGERPRINT")
	pkg := fs.String("package", "", "the MSI being installed (OriginalDatabase)")
	version := fs.String("version", "", "ProductVersion")
	sec := fs.String("security-version", "", "MMPSECURITYVERSION")
	reenroll := fs.String("reenroll", "", "REENROLL")
	fs.Parse(args)
	tmp, err := os.CreateTemp("", "mmp-setup-*.ps1")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.Remove(tmp.Name())
	tmp.Write(setupScript)
	tmp.Close()
	exe, _ := os.Executable()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	a := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", tmp.Name(), "-Mode", *mode, "-Bin", filepath.Dir(exe)}
	// powershell.exe -File drops an empty argument and then misses the parameter's value: pass only what is set
	// (MSI properties that aren't given arrive as "").
	for _, p := range []struct{ name, v string }{{"-TrustFile", *trustFile}, {"-Token", *token}, {"-CAFingerprint", *pin},
		{"-Package", *pkg}, {"-Version", *version}, {"-SecurityVersion", *sec}, {"-Reenroll", *reenroll}} {
		if p.v != "" {
			a = append(a, p.name, p.v)
		}
	}
	c := exec.Command(ps, a...)
	var out io.Writer = os.Stdout
	if f, err := os.OpenFile(`C:\ProgramData\MMP\logs\setup.log`, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil && *mode != "uninstall" {
		defer f.Close()
		fmt.Fprintf(f, "---- %s setup %s %s\n", time.Now().UTC().Format(time.RFC3339), *mode, *version)
		out = io.MultiWriter(os.Stdout, f)
	}
	c.Stdout, c.Stderr = out, out
	if err := c.Run(); err != nil {
		fmt.Fprintln(out, "setup:", err)
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

// watchdog is one run of the update watchdog (LLD Client 8.9 step 6), from the SYSTEM scheduled task \MMP\Watchdog;
// it runs as the copy of the previous executor in executor\rollback\.
func watchdog(args []string) int {
	fs := flag.NewFlagSet("watchdog", flag.ExitOnError)
	data := fs.String("data", `C:\ProgramData\MMP`, "data directory")
	fs.Parse(args)
	logDir := filepath.Join(*data, "logs")
	logger := log.New(winsvc.LogFile(logDir, "watchdog.log"), "mmp-watchdog: ", log.LstdFlags|log.LUTC)
	note, err := update.Watchdog(filepath.Join(*data, "executor"), &update.Windows{LogDir: logDir}, time.Now().Unix())
	if err != nil {
		logger.Print(err)
		return 1
	}
	if note != "no update" {
		logger.Print(note)
	}
	return 0
}
