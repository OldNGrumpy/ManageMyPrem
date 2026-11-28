// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package run

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"mmp/common/payload"
)

// ReadOutputs reads stdout, stderr and result.json from a run directory with the checks of LLD Client 6.3 (R151):
// the directory is opened with O_DIRECTORY|O_NOFOLLOW and must be owned by an accepted UID (ownerOK); each file is
// opened with openat(O_NOFOLLOW|O_NONBLOCK) and accepted only as a regular file with link count 1 and the
// directory's owner. A refused file isn't read; it is reported as an output error.
func ReadOutputs(dir string, ownerOK func(uid uint32) bool) (stdout, stderr, result []byte, errs []payload.OutputError, err error) {
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defer unix.Close(dfd)
	var dst unix.Stat_t
	if err := unix.Fstat(dfd, &dst); err != nil {
		return nil, nil, nil, nil, err
	}
	if !ownerOK(dst.Uid) {
		return nil, nil, nil, nil, errors.New("run: run directory has an unexpected owner")
	}
	read := func(name, stream string, limit int64) []byte {
		b, reason := readOne(dfd, name, dst.Uid, limit)
		if reason != "" {
			errs = append(errs, payload.OutputError{Stream: stream, Reason: reason})
		}
		return b
	}
	stdout = read("stdout", "stdout", MaxRead)
	stderr = read("stderr", "stderr", MaxRead)
	result = read("result.json", "result", MaxResult+1)
	return stdout, stderr, result, errs, nil
}

func readOne(dfd int, name string, owner uint32, limit int64) ([]byte, string) {
	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return nil, "symlink"
	}
	if err != nil {
		return nil, "open"
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, "open"
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, "not_regular"
	case st.Nlink != 1:
		return nil, "links"
	case st.Uid != owner:
		return nil, "owner"
	}
	if st.Size <= limit {
		b, err := io.ReadAll(io.LimitReader(f, limit))
		if err != nil {
			return nil, "open"
		}
		return b, ""
	}
	if name == "result.json" { // over the cap: limit bytes say so (too_large), nothing more is read
		b := make([]byte, limit)
		if _, err := io.ReadFull(f, b); err != nil {
			return nil, "open"
		}
		return b, ""
	}
	// A stream larger than the read limit: the head and the tail, enough for the head+tail cap that follows (6.3).
	half := limit / 2
	head := make([]byte, half)
	tail := make([]byte, half)
	if _, err := io.ReadFull(f, head); err != nil {
		return nil, "open"
	}
	if _, err := f.ReadAt(tail, st.Size-half); err != nil && !errors.Is(err, io.EOF) {
		return nil, "open"
	}
	return append(head, tail...), ""
}
