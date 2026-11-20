// Copyright 2026 The gVisor Authors.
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

package dind_restore_test

import (
	"bytes"
	"context"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

var (
	oldPodAddr = netip.AddrFrom4([4]byte{192, 168, 1, 10})
	newPodAddr = netip.AddrFrom4([4]byte{192, 168, 1, 20})
	gateway    = netip.AddrFrom4([4]byte{192, 168, 1, 1})
	bridgeAddr = netip.AddrFrom4([4]byte{172, 17, 0, 1})
	inner      = netip.AddrFrom4([4]byte{172, 17, 0, 2})
	remote     = netip.AddrFrom4([4]byte{10, 0, 0, 53})
)

const (
	hostNICName   = "eth0"
	bridgeNICName = "docker0"
)

func newRootStack() *stack.Stack {
	return stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
}

func addAddr(t *testing.T, s *stack.Stack, id tcpip.NICID, addr netip.Addr, prefix int) {
	t.Helper()
	pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(addr, prefix)}
	if err := s.AddProtocolAddress(id, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(%d, %s): %s", id, addr, err)
	}
}

// configureHost mimics runsc's network configuration of the pod interface.
func configureHost(t *testing.T, s *stack.Stack, name string, addr netip.Addr) (tcpip.NICID, *channel.Endpoint) {
	t.Helper()
	ep := channel.New(16, 1500, "")
	id := s.NextNICID()
	if err := s.CreateNICWithOptions(id, ep, stack.NICOptions{Name: name}); err != nil {
		t.Fatalf("CreateNICWithOptions(%s): %s", name, err)
	}
	addAddr(t, s, id, addr, 24)
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, Gateway: gateway, NIC: id})
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatal(err)
	}
	return id, ep
}

// newDinDRoot builds a root stack with a pod interface and a sandbox-created
// Docker bridge whose traffic is masqueraded out of the pod interface.
func newDinDRoot(t *testing.T) (*stack.Stack, *channel.Endpoint, *channel.Endpoint) {
	t.Helper()
	s := newRootStack()
	_, hostEP := configureHost(t, s, hostNICName, oldPodAddr)
	bridgeEP := channel.New(16, 1500, "")
	bridgeID := s.NextNICID()
	if err := s.CreateNICWithOptions(bridgeID, bridgeEP, stack.NICOptions{Name: bridgeNICName, Kind: "bridge", Checkpointable: true}); err != nil {
		t.Fatal(err)
	}
	addAddr(t, s, bridgeID, bridgeAddr, 16)
	s.AddRoute(tcpip.Route{Destination: netip.PrefixFrom(bridgeAddr, 16).Masked(), NIC: bridgeID})
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatal(err)
	}
	table := stack.Table{
		Rules: []stack.Rule{
			{Target: &stack.AcceptTarget{}},
			{Target: &stack.AcceptTarget{}},
			{Target: &stack.AcceptTarget{}},
			{Target: &stack.AcceptTarget{}},
			{
				Filter: stack.IPHeaderFilter{OutputInterface: hostNICName},
				Target: &stack.MasqueradeTarget{NetworkProtocol: ipv4.ProtocolNumber},
			},
			{Target: &stack.AcceptTarget{}},
		},
		BuiltinChains: [stack.NumHooks]int{
			stack.Prerouting:  0,
			stack.Input:       1,
			stack.Forward:     2,
			stack.Output:      3,
			stack.Postrouting: 4,
		},
	}
	s.IPTables().ForceReplaceTable(stack.NATID, table, false /* ipv6 */)
	return s, hostEP, bridgeEP
}

func udpPacket(src, dst netip.Addr, srcPort, dstPort uint16) *stack.PacketBuffer {
	payload := []byte("ping")
	totalLen := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	hdr := make([]byte, totalLen)
	ip := header.IPv4(hdr)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(udp.ProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(ip.Payload())
	u.Encode(&header.UDPFields{SrcPort: srcPort, DstPort: dstPort, Length: uint16(header.UDPMinimumSize + len(payload))})
	copy(u.Payload(), payload)
	xsum := header.PseudoHeaderChecksum(udp.ProtocolNumber, src, dst, uint16(len(u)))
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(hdr)})
}

func udpFromInner(srcPort uint16) *stack.PacketBuffer {
	return udpPacket(inner, remote, srcPort, 53)
}

// forwardedTuple injects a packet on in and returns the source and
// destination of what is forwarded out of out.
func forwardedTuple(t *testing.T, in, out *channel.Endpoint, pkt *stack.PacketBuffer) (src tcpip.FullAddress, dst tcpip.FullAddress) {
	t.Helper()
	in.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	got := out.Read()
	if got == nil {
		t.Fatal("packet was not forwarded")
	}
	defer got.DecRef()
	v := stack.PayloadSince(got.NetworkHeader())
	defer v.Release()
	ip := header.IPv4(v.AsSlice())
	u := header.UDP(ip.Payload())
	return tcpip.FullAddress{Addr: ip.SourceAddress(), Port: u.SourcePort()}, tcpip.FullAddress{Addr: ip.DestinationAddress(), Port: u.DestinationPort()}
}

func forwardedSource(t *testing.T, in, out *channel.Endpoint, srcPort uint16) netip.Addr {
	t.Helper()
	src, _ := forwardedTuple(t, in, out, udpFromInner(srcPort))
	return src.Addr
}

// checkpointAndConfigure follows runsc up to restore: save with removeConf,
// then on the destination reset the root stack and configure the pod
// interface with newAddr.
func checkpointAndConfigure(t *testing.T, s *stack.Stack, newAddr netip.Addr) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	s.SetRemoveConf(true)
	s.Pause()
	var img bytes.Buffer
	if _, err := state.Save(context.Background(), &img, s); err != nil {
		t.Fatal(err)
	}
	restored := newRootStack()
	if _, err := state.Load(context.Background(), &img, restored); err != nil {
		t.Fatal(err)
	}
	restored.ResetConfig()
	_, hostEP := configureHost(t, restored, hostNICName, newAddr)
	return restored, hostEP
}

func checkpointAndRestore(t *testing.T, s *stack.Stack, newAddr netip.Addr) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	restored, hostEP := checkpointAndConfigure(t, s, newAddr)
	restored.Restore()
	return restored, hostEP
}

func setHostMasqueradePort(s *stack.Stack, port uint16) {
	table := s.IPTables().GetTable(stack.NATID, false)
	table.Rules[table.BuiltinChains[stack.Postrouting]].Target = &stack.MasqueradeTarget{
		NetworkProtocol: ipv4.ProtocolNumber, Ports: stack.PortOrIdentRange{Start: port, Size: 1},
	}
	s.IPTables().ForceReplaceTable(stack.NATID, table, false)
}

// TestMasqueradeFlowAfterPodAddressChange checks that a flow masqueraded
// before restore stops using the vanished pod address, as Linux does through
// nf_nat_masquerade's inetaddr notifier.
func TestMasqueradeFlowAfterPodAddressChange(t *testing.T) {
	s, hostEP, bridgeEP := newDinDRoot(t)
	const flowPort, newFlowPort = 40000, 40001
	if got := forwardedSource(t, bridgeEP, hostEP, flowPort); got != oldPodAddr {
		t.Fatalf("before checkpoint: source = %s, want %s", got, oldPodAddr)
	}

	restored, newHostEP := checkpointAndRestore(t, s, newPodAddr)
	defer restored.Destroy()
	restoredBridge, ok := restored.GetLinkEndpointByName(bridgeNICName).(*channel.Endpoint)
	if !ok {
		t.Fatal("docker0 was not preserved")
	}

	if got := forwardedSource(t, restoredBridge, newHostEP, newFlowPort); got != newPodAddr {
		t.Fatalf("new flow after restore: source = %s, want %s", got, newPodAddr)
	}
	if got := forwardedSource(t, restoredBridge, newHostEP, flowPort); got != newPodAddr {
		t.Errorf("existing flow after restore: source = %s, want %s (stale conntrack keeps the old pod address)", got, newPodAddr)
	}
}

// TestRestoreBridgeHairpinMasquerade checks that a MASQUERADE binding on a
// preserved bridge keeps its original port across restore.
func TestRestoreBridgeHairpinMasquerade(t *testing.T) {
	s, _, bridge := newDinDRoot(t)
	backend := netip.AddrFrom4([4]byte{172, 17, 0, 3})
	setRules := func(port uint16) {
		table := s.IPTables().GetTable(stack.NATID, false)
		table.Rules[table.BuiltinChains[stack.Prerouting]].Target = &stack.DNATTarget{
			NetworkProtocol: ipv4.ProtocolNumber, Addr: backend, ChangeAddress: true,
		}
		table.Rules[table.BuiltinChains[stack.Postrouting]] = stack.Rule{
			Filter: stack.IPHeaderFilter{OutputInterface: bridgeNICName},
			Target: &stack.MasqueradeTarget{NetworkProtocol: ipv4.ProtocolNumber, Ports: stack.PortOrIdentRange{Start: port, Size: 1}},
		}
		s.IPTables().ForceReplaceTable(stack.NATID, table, false)
	}
	check := func(ep *channel.Endpoint, flowPort, wantPort uint16) {
		t.Helper()
		pkt := udpFromInner(flowPort)
		ep.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
		out := ep.Read()
		if out == nil {
			t.Fatal("hairpin packet was not forwarded")
		}
		defer out.DecRef()
		v := stack.PayloadSince(out.NetworkHeader())
		defer v.Release()
		ip := header.IPv4(v.AsSlice())
		port := header.UDP(ip.Payload()).SourcePort()
		if ip.SourceAddress() != bridgeAddr || ip.DestinationAddress() != backend || port != wantPort {
			t.Fatalf("hairpin translated to %s:%d -> %s, want %s:%d -> %s", ip.SourceAddress(), port, ip.DestinationAddress(), bridgeAddr, wantPort, backend)
		}
	}
	setRules(42000)
	check(bridge, 40000, 42000)
	// A fresh mapping would now choose a different port.
	setRules(42001)
	restored, _ := checkpointAndRestore(t, s, newPodAddr)
	defer restored.Destroy()
	ep := restored.GetLinkEndpointByName(bridgeNICName).(*channel.Endpoint)
	check(ep, 40000, 42000)
	check(ep, 40001, 42001)
}

// TestRestoreSameAddressKeepsMasquerade checks that restoring with the same
// pod address keeps an existing MASQUERADE binding and its original port.
func TestRestoreSameAddressKeepsMasquerade(t *testing.T) {
	s, hostEP, bridgeEP := newDinDRoot(t)
	setHostMasqueradePort(s, 42000)
	if src, _ := forwardedTuple(t, bridgeEP, hostEP, udpFromInner(40000)); src.Addr != oldPodAddr || src.Port != 42000 {
		t.Fatalf("before checkpoint: source = %s:%d, want %s:42000", src.Addr, src.Port, oldPodAddr)
	}
	// A fresh mapping would now choose a different port.
	setHostMasqueradePort(s, 42001)
	restored, newHostEP := checkpointAndRestore(t, s, oldPodAddr)
	defer restored.Destroy()
	bridge := restored.GetLinkEndpointByName(bridgeNICName).(*channel.Endpoint)
	for _, tc := range []struct{ flow, want uint16 }{{40000, 42000}, {40001, 42001}} {
		if src, _ := forwardedTuple(t, bridge, newHostEP, udpFromInner(tc.flow)); src.Addr != oldPodAddr || src.Port != tc.want {
			t.Errorf("flow %d after restore: source = %s:%d, want %s:%d", tc.flow, src.Addr, src.Port, oldPodAddr, tc.want)
		}
	}
}

// TestPacketBeforeConntrackRestore sends a packet for a published port after
// the pod interface is configured but before PrepareRestore. Translating it
// must not crash, and the port must work once restore completes.
func TestPacketBeforeConntrackRestore(t *testing.T) {
	const publishedPort, containerPort = 18081, 8080
	s, _, _ := newDinDRoot(t)
	table := s.IPTables().GetTable(stack.NATID, false)
	table.Rules[table.BuiltinChains[stack.Prerouting]] = stack.Rule{
		Filter: stack.IPHeaderFilter{InputInterface: hostNICName},
		Target: &stack.DNATTarget{NetworkProtocol: ipv4.ProtocolNumber, Addr: inner, Port: containerPort, ChangeAddress: true, ChangePort: true},
	}
	s.IPTables().ForceReplaceTable(stack.NATID, table, false)

	restored, hostEP := checkpointAndConfigure(t, s, newPodAddr)
	defer restored.Destroy()
	early := udpPacket(remote, newPodAddr, 50000, publishedPort)
	hostEP.InjectInbound(ipv4.ProtocolNumber, early)
	early.DecRef()
	for p := hostEP.Read(); p != nil; p = hostEP.Read() {
		p.DecRef()
	}

	restored.Restore()
	bridge := restored.GetLinkEndpointByName(bridgeNICName).(*channel.Endpoint)
	if _, dst := forwardedTuple(t, hostEP, bridge, udpPacket(remote, newPodAddr, 50001, publishedPort)); dst.Addr != inner || dst.Port != containerPort {
		t.Errorf("published port after restore: destination = %s:%d, want %s:%d", dst.Addr, dst.Port, inner, containerPort)
	}
}
