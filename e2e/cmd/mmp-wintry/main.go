// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

// mmp-wintry is a LAB-ONLY probe for the Windows runner (LLD Client 6.2, 6.3), not part of the client: run as SYSTEM
// (a one-shot scheduled task) on a machine where install-lab.ps1 has run, it starts PowerShell bodies through
// run/windows exactly as the executor does (S4U batch logon of mmp-ro, low integrity, per-run directory and Job
// Object) and prints each outcome as JSON. Cases:
//
//	mmp-wintry -out C:\mmp-3a\wintry.json
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"mmp/client/run"
	winrun "mmp/client/run/windows"
	"mmp/common/ids"
)

type tcase struct {
	Name, Body string
	Timeout    int64
}

var cases = []tcase{
	{"env", "Write-Output \"PATH=$env:PATH\"; Get-ChildItem env: | ForEach-Object { $_.Name }; Get-Command whoami.exe -ErrorAction SilentlyContinue | ForEach-Object Source", 30},
	{"whoami", `$r = [ordered]@{ user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  integrity = (whoami /groups | Select-String 'Mandatory Label').ToString().Trim()
  params = $MMP.params; job = $MMP.job.job_id; workdir = $env:MMP_WORKDIR; temp = $env:TEMP }
$r | ConvertTo-Json -Compress | Set-Content -Encoding UTF8 -NoNewline $env:MMP_RESULT
Write-Output "hej from $($env:MMP_RUN_ID)"`, 60},
	{"cim", `Get-CimInstance Win32_OperatingSystem | Select-Object -ExpandProperty Caption`, 60},
	{"denied-writes", `foreach ($p in 'C:\Windows\mmp-probe.txt','C:\ProgramData\mmp-probe.txt','C:\Windows\Temp\mmp-probe.txt','C:\Users\Public\mmp-probe.txt','HKLM:\SOFTWARE\MMPProbe') {
  try { if ($p -like 'HKLM:*') { New-Item $p -ErrorAction Stop | Out-Null } else { Set-Content $p 'x' -ErrorAction Stop }; "ALLOWED $p" } catch { "denied $p" } }
try { (New-Object Net.Sockets.TcpClient).Connect('192.0.2.193', 8445); 'ALLOWED net 192.0.2.193:8445' } catch { 'denied net 192.0.2.193:8445' }
try { Get-Content C:\ProgramData\MMP\executor\state.db -TotalCount 1 -ErrorAction Stop | Out-Null; 'ALLOWED read executor state' } catch { 'denied read executor state' }
try { Get-Content C:\ProgramData\MMP\agent\tls.key -TotalCount 1 -ErrorAction Stop | Out-Null; 'ALLOWED read agent key' } catch { 'denied read agent key' }`, 60},
	{"timeout", `Start-Process -WindowStyle Hidden powershell -ArgumentList '-NoProfile','-Command','Start-Sleep 300'; Start-Sleep 300`, 5},
	{"exit3010", `exit 3010`, 30},
	{"flood", `$s = 'x' * 1023; for ($i = 0; $i -lt 3000; $i++) { [Console]::Out.WriteLine($s) }; [Console]::Error.WriteLine('err tail')`, 60},
	{"bom-result", "'{\"summary\":\"bom\"}' | Set-Content -Encoding UTF8 $env:MMP_RESULT", 30},
	{"result-link", `Remove-Item $env:MMP_RESULT; cmd /c mklink /H "$env:MMP_RESULT" "$env:MMP_WORKDIR\script.ps1" | Out-Null`, 30},
}

func main() {
	out := flag.String("out", `C:\mmp-3a\wintry.json`, "report file")
	flag.Parse()
	r := &winrun.Runner{TasksDir: `C:\ProgramData\MMP\executor\tasks`, ROUser: "mmp-ro"}
	report := map[string]any{}
	for _, c := range cases {
		id := ids.NewUUIDv7()
		stdin, _ := json.Marshal(map[string]any{"params": map[string]any{"greeting": "Hej"}, "job": map[string]any{"job_id": "wintry-" + c.Name, "run_id": id}})
		t0 := time.Now()
		res := map[string]any{}
		if _, err := r.Start(context.Background(), run.Spec{RunID: id, Interpreter: "powershell", Body: c.Body, Stdin: stdin,
			Env: map[string]string{"MMP_JOB_ID": "wintry-" + c.Name, "MMP_RUN_ID": id, "MMP_TASK_ID": "lab.wintry", "MMP_P_GREETING": "x"}, TimeoutS: c.Timeout}); err != nil {
			res["start_error"] = err.Error()
		} else if o, err := r.Wait(context.Background(), id, c.Timeout); err != nil {
			res["wait_error"] = err.Error()
		} else {
			res["exit"], res["termination"], res["output_errors"] = o.ExitCode, o.Termination, o.OutputErrors
			res["stdout_bytes"], res["stderr_bytes"] = len(o.Stdout), len(o.Stderr)
			res["stdout"], res["stderr"], res["result"] = clip(o.Stdout), clip(o.Stderr), string(o.Result)
			_, statErr := os.Stat(`C:\ProgramData\MMP\executor\tasks\` + id)
			res["run_dir_removed"] = os.IsNotExist(statErr)
		}
		res["seconds"] = time.Since(t0).Seconds()
		report[c.Name] = res
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	os.WriteFile(*out, b, 0o644)
	fmt.Println(string(b))
}

func clip(b []byte) string {
	if len(b) > 600 {
		return string(b[:300]) + " … " + string(b[len(b)-300:])
	}
	return string(b)
}
