// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

package winrun

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntdll               = windows.NewLazySystemDLL("ntdll.dll")
	procNtResumeProcess = ntdll.NewProc("NtResumeProcess")
)

// Job limits (6.2 step 4).
const (
	MaxProcesses = 256
	MaxJobMemory = 1 << 30
)

// newJob is a Job Object with KILL_ON_JOB_CLOSE, at most MaxProcesses processes and MaxJobMemory bytes, and no
// breakaway (neither BREAKAWAY_OK nor SILENT_BREAKAWAY_OK).
func newJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
		windows.JOB_OBJECT_LIMIT_JOB_MEMORY
	info.BasicLimitInformation.ActiveProcessLimit = MaxProcesses
	info.JobMemoryLimit = MaxJobMemory
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func resumeProcess(p windows.Handle) error {
	if r, _, _ := procNtResumeProcess.Call(uintptr(p)); r != 0 {
		return fmt.Errorf("NtResumeProcess: NTSTATUS 0x%08x", uint32(r))
	}
	return nil
}

// setSD applies the DACL (protected) and, if the descriptor has one, the mandatory label from sddl to a file or
// directory.
func setSD(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var sacl *windows.ACL
	if strings.Contains(sddl, "S:") {
		if sacl, _, err = sd.SACL(); err != nil {
			return err
		}
		info |= windows.LABEL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, dacl, sacl)
}

// setOwner makes sid the owner of path (needs SeRestorePrivilege, which SYSTEM holds).
func setOwner(path, sid string) error {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return err
	}
	if err := EnablePrivilege("SeRestorePrivilege"); err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, s, nil, nil, nil)
}

// readResult reads result.json with the checks of 6.3 (R151): opened without following a reparse point, and accepted
// only as a regular file (no directory, no reparse point) with one link whose owner is one of owners. A refused file
// isn't read; the reason goes into RESULT.output_error.
func readResult(path string, owners []string, limit int64) ([]byte, string) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, "open"
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, "" // removed by the task: no structured result
	}
	if err != nil {
		return nil, "open"
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		windows.CloseHandle(h)
		return nil, "open"
	}
	switch {
	case fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		windows.CloseHandle(h)
		return nil, "symlink"
	case fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		windows.CloseHandle(h)
		return nil, "not_regular"
	case fi.NumberOfLinks != 1:
		windows.CloseHandle(h)
		return nil, "links"
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		windows.CloseHandle(h)
		return nil, "open"
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil || !containsFold(owners, o.String()) {
		windows.CloseHandle(h)
		return nil, "owner"
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, "open"
	}
	return b, ""
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// removeTree deletes a run directory without following reparse points: a reparse point (junction, symlink) is
// removed itself, never descended into.
func removeTree(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return windows.RemoveDirectory(windows.StringToUTF16Ptr(path))
		}
		return os.Remove(path)
	}
	if fi.IsDir() {
		ents, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if err := removeTree(path + `\` + e.Name()); err != nil {
				return err
			}
		}
		return windows.RemoveDirectory(windows.StringToUTF16Ptr(path))
	}
	windows.SetFileAttributes(windows.StringToUTF16Ptr(path), windows.FILE_ATTRIBUTE_NORMAL)
	return os.Remove(path)
}

// StartInJob starts cmd (as the executor, SYSTEM) suspended, puts it in a new kill-on-close Job Object and resumes
// it; the WUA helper runs this way (LLD Client 8.5). The caller closes the job (which kills the tree) and the process
// handle.
func StartInJob(cmd *exec.Cmd) (job, process windows.Handle, err error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW
	if err := cmd.Start(); err != nil {
		return 0, 0, err
	}
	process, err = windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_SUSPEND_RESUME|
		windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		cmd.Process.Kill()
		return 0, 0, err
	}
	if job, err = newJob(); err == nil {
		if err = windows.AssignProcessToJobObject(job, process); err == nil {
			err = resumeProcess(process)
		}
	}
	if err != nil {
		windows.TerminateProcess(process, 1)
		windows.CloseHandle(process)
		if job != 0 {
			windows.CloseHandle(job)
		}
		return 0, 0, err
	}
	return job, process, nil
}
