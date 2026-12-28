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
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRetireOnlyObsoleteGuestConnections(t *testing.T) {
	addr, err := netlink.ParseAddr("192.0.2.1/24")
	require.NoError(t, err)
	old := []netlink.Addr{*addr}
	current := net.ParseIP("192.0.2.2")
	require.NoError(t, retireGuestTCP(old, addr.IP))
	s := &netlink.Socket{Family: unix.AF_INET, State: 1, ID: netlink.SocketID{
		Source: addr.IP, Destination: net.ParseIP("192.0.2.3"), SourcePort: 123, DestinationPort: 456, Cookie: [2]uint32{42, 73},
	}}
	require.True(t, retiredTCP(s, old, current))
	require.False(t, retiredTCP(s, old, addr.IP))
	b := tcpDiagRequest(s)
	require.Equal(t, []byte{0, 123, 1, 200, 192, 0, 2, 1}, b[8:16])
	require.Equal(t, uint32(42), binary.NativeEndian.Uint32(b[48:]))
	require.Equal(t, uint32(73), binary.NativeEndian.Uint32(b[52:]))
	s.Family = unix.AF_INET6
	require.Equal(t, addr.IP.To16(), net.IP(tcpDiagRequest(s)[12:28]))
	for _, state := range []uint8{6, 7, 10} {
		s.State = state
		require.False(t, retiredTCP(s, old, current))
	}
	s.State = 1
	for _, ip := range []net.IP{current, net.IPv4(127, 0, 0, 1), net.ParseIP("192.0.2.4")} {
		s.ID.Source = ip
		require.False(t, retiredTCP(s, old, current))
	}
}

func TestMissingTCPDiag(t *testing.T) {
	for _, err := range []error{os.NewSyscallError("socket", unix.EPROTONOSUPPORT), unix.ENOENT} {
		require.True(t, missingTCPDiag(err))
	}
	for _, err := range []error{nil, unix.EPERM, unix.EACCES, unix.EIO, unix.EINVAL} {
		require.False(t, missingTCPDiag(err))
	}
}
