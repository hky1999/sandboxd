// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"encoding/binary"
	"errors"
	"log"
	"net"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// A read waiting on a peer at the previous IP can otherwise block forever
// after restore. Leave listeners, local IPC and unchanged addresses alone.
func retiredTCP(s *netlink.Socket, old []netlink.Addr, current net.IP) bool {
	const (
		established = 1
		synSent     = 2
		closeWait   = 8
	)
	if s.State != established && s.State != synSent && s.State != closeWait {
		return false
	}
	local := s.ID.Source
	if local.IsLoopback() || local.Equal(current) || local.Equal(s.ID.Destination) {
		return false
	}
	for _, addr := range old {
		if local.Equal(addr.IP) {
			return true
		}
	}
	return false
}

func retireGuestTCP(old []netlink.Addr, current net.IP) error {
	if len(old) == 1 && old[0].IP.Equal(current) {
		return nil
	}
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		sockets, err := netlink.SocketDiagTCP(family)
		if family == unix.AF_INET6 && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.ENOENT)) {
			continue
		}
		// Older PVM guest kernels have no INET_DIAG at all. Preserve
		// their reconnect contract. Never hide a failed destroy or a
		// permission error on a kernel that provides diagnostics.
		if family == unix.AF_INET && missingTCPDiag(err) {
			log.Printf("guest TCP diagnostics unavailable, restored applications must time out stale peers: %v", err)
			return nil
		}
		if err != nil {
			return err
		}
		for _, s := range sockets {
			if !retiredTCP(s, old, current) {
				continue
			}
			// Match the kernel's socket cookie as well as the tuple. A peer
			// closing during the dump must never invalidate a newer connection.
			const sockDestroy = 21
			req := nl.NewNetlinkRequest(sockDestroy, unix.NLM_F_ACK)
			req.AddRawData(tcpDiagRequest(s))
			if _, err := req.Execute(unix.NETLINK_INET_DIAG, 0); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESTALE) {
				return err
			}
		}
	}
	return nil
}

func missingTCPDiag(err error) bool {
	return errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.ENOENT)
}

// Linux inet_diag_req_v2 embeds an inet_diag_sockid with network-order
// ports and addresses but native-order interface index and cookie.
func tcpDiagRequest(s *netlink.Socket) []byte {
	b := make([]byte, 56)
	b[0], b[1] = s.Family, unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(b[4:], 1<<s.State)
	binary.BigEndian.PutUint16(b[8:], s.ID.SourcePort)
	binary.BigEndian.PutUint16(b[10:], s.ID.DestinationPort)
	if s.Family == unix.AF_INET {
		copy(b[12:], s.ID.Source.To4())
		copy(b[28:], s.ID.Destination.To4())
	} else {
		copy(b[12:], s.ID.Source.To16())
		copy(b[28:], s.ID.Destination.To16())
	}
	binary.NativeEndian.PutUint32(b[44:], s.ID.Interface)
	binary.NativeEndian.PutUint32(b[48:], s.ID.Cookie[0])
	binary.NativeEndian.PutUint32(b[52:], s.ID.Cookie[1])
	return b
}
