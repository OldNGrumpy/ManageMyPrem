// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package egress

// From PoC-LinuxEgress/src/diag.go (verified on Ubuntu 24.04, Debian 13, RHEL 8.10–10.2, Leap 16.1, SLES 16.0).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	sizeofSockID     = 48
	sizeofReqV2      = 8 + sizeofSockID
	sizeofDiagMsg    = 4 + sizeofSockID + 20
	inetDiagCgroupID = 21 // INET_DIAG_CGROUP_ID (kernel 5.7+)
	tcpEstablished   = 1
	nlmsgHdrLen      = 16
	rtaHdrLen        = 4
)

// ErrNoCgroupAttr: the kernel (< 5.7) doesn't report INET_DIAG_CGROUP_ID; the uid is still known (L16).
var ErrNoCgroupAttr = errors.New("egress: kernel didn't include INET_DIAG_CGROUP_ID")

// SockDiag is the Owner check through NETLINK_SOCK_DIAG: client is the task's end (as the proxy sees it, the remote
// address), proxy the listener's end.
func SockDiag(client, proxy *net.TCPAddr) (uint64, uint32, bool, error) {
	cg, uid, err := socketCgroupID(client, proxy)
	if errors.Is(err, ErrNoCgroupAttr) {
		return 0, uid, false, nil
	}
	return cg, uid, err == nil, err
}

func socketCgroupID(local, remote *net.TCPAddr) (uint64, uint32, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return 0, 0, fmt.Errorf("netlink socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, 0, err
	}
	family := byte(unix.AF_INET)
	if local.IP.To4() == nil {
		family = unix.AF_INET6
	}
	req := make([]byte, nlmsgHdrLen+sizeofReqV2)
	binary.LittleEndian.PutUint32(req[0:], uint32(len(req)))
	binary.LittleEndian.PutUint16(req[4:], unix.SOCK_DIAG_BY_FAMILY)
	binary.LittleEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.LittleEndian.PutUint32(req[8:], 1)
	p := req[nlmsgHdrLen:]
	p[0] = family
	p[1] = unix.IPPROTO_TCP
	binary.LittleEndian.PutUint32(p[4:], 1<<tcpEstablished)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, 0, fmt.Errorf("sendto: %w", err)
	}
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return 0, 0, fmt.Errorf("recvfrom: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return 0, 0, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return 0, 0, errors.New("egress: socket not found")
			case syscall.NLMSG_ERROR:
				return 0, 0, errors.New("egress: netlink error")
			}
			d := m.Data
			if len(d) < sizeofDiagMsg {
				continue
			}
			id := d[4 : 4+sizeofSockID]
			sport := binary.BigEndian.Uint16(id[0:])
			dport := binary.BigEndian.Uint16(id[2:])
			var src, dst net.IP
			if family == unix.AF_INET {
				src, dst = net.IP(id[4:8]), net.IP(id[20:24])
			} else {
				src, dst = net.IP(id[4:20]), net.IP(id[20:36])
			}
			uid := binary.LittleEndian.Uint32(d[4+sizeofSockID+12:])
			var cg uint64
			has := false
			attrs := d[sizeofDiagMsg:]
			for len(attrs) >= rtaHdrLen {
				l := int(binary.LittleEndian.Uint16(attrs[0:]))
				t := binary.LittleEndian.Uint16(attrs[2:])
				if l < rtaHdrLen || l > len(attrs) {
					break
				}
				if t == inetDiagCgroupID && l >= rtaHdrLen+8 {
					cg, has = binary.LittleEndian.Uint64(attrs[rtaHdrLen:]), true
				}
				al := (l + 3) &^ 3
				if al > len(attrs) {
					break
				}
				attrs = attrs[al:]
			}
			if int(sport) == local.Port && int(dport) == remote.Port && src.Equal(local.IP) && dst.Equal(remote.IP) {
				if !has {
					return 0, uid, ErrNoCgroupAttr
				}
				return cg, uid, nil
			}
		}
	}
}

// UnitCgroupID is the cgroup v2 ID (the directory inode) of a system service unit.
func UnitCgroupID(unit string) (uint64, error) {
	if !strings.HasSuffix(unit, ".service") || strings.ContainsAny(unit, "/") {
		return 0, fmt.Errorf("egress: unit %q", unit)
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join("/sys/fs/cgroup/system.slice", unit), &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}
