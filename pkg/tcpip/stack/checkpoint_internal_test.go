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

package stack

import (
	"bytes"
	"context"
	"io"
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/testutil"
)

// startConntrackWriters keeps creating connections with distinct tuples, as
// link RX goroutines do while a live checkpoint encodes the stack.
func startConntrackWriters(n int, process func(*PacketBuffer) bool) (stop func(), created *atomicbitops.Int64) {
	created = new(atomicbitops.Int64)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < n; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			src := netip.AddrFrom4([4]byte{10, byte(g), 0, 1})
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				port := uint16(1024 + i%256)
				pkt := genTCPPacket(genTCPOpts{srcAddr: &src, srcPort: &port})
				if process(pkt) {
					created.Add(1)
				}
				pkt.DecRef()
			}
		}(g)
	}
	return func() { close(done); wg.Wait() }, created
}

func newModifiedTables() *IPTables {
	it := DefaultTables(faketime.NewManualClock(), rand.New(rand.NewSource(0)))
	it.ForceReplaceTable(FilterID, it.GetTable(FilterID, false), false)
	return it
}

// TestConntrackSaveDuringPacketHooks encodes the table while packets keep
// traversing the hooks. Run it with --config=race to report unsynchronized
// accesses.
func TestConntrackSaveDuringPacketHooks(t *testing.T) {
	it := newModifiedTables()
	var route Route
	route.routeInfo.Loop = PacketLoop
	runConcurrentSave(t, it, func(pkt *PacketBuffer) bool {
		return it.CheckOutput(pkt, &route, "eth0") && it.CheckPostrouting(pkt, &route, nil, "eth0")
	})
}

func runConcurrentSave(t *testing.T, it *IPTables, process func(*PacketBuffer) bool) {
	t.Helper()
	stop, count := startConntrackWriters(4, process)
	done := make(chan error, 1)
	go func() {
		defer stop()
		for i := 0; i < 8; i++ {
			start := count.Load()
			for count.Load() == start {
				time.Sleep(time.Millisecond)
			}
			_, err := state.Save(context.Background(), io.Discard, it)
			it.resumeAfterSave()
			if err != nil {
				done <- err
				return
			}
		}
		start := count.Load()
		for count.Load() == start {
			time.Sleep(time.Millisecond)
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("traffic and live saves did not both advance")
	}
}

// saveDuringReject pauses the INPUT target while the writer freezes conntrack.
type saveDuringReject struct {
	it              *IPTables
	entered, resume chan struct{}
	replied         bool
}

func (r *saveDuringReject) SendRejectionError(_ *PacketBuffer, _ RejectIPv4WithICMPType, _ Hook) tcpip.Error {
	close(r.entered)
	<-r.resume
	var route Route
	route.routeInfo.Loop = PacketLoop
	flags := header.TCPFlagRst
	pkt := genTCPPacket(genTCPOpts{flags: &flags})
	defer pkt.DecRef()
	r.replied = r.it.CheckOutput(pkt, &route, "eth0") && r.it.CheckPostrouting(pkt, &route, nil, "eth0")
	return nil
}

func TestLiveSaveDuringInputReject(t *testing.T) {
	it := newModifiedTables()
	reject := &saveDuringReject{it: it, entered: make(chan struct{}), resume: make(chan struct{})}
	filter := it.GetTable(FilterID, false)
	filter.Rules[filter.BuiltinChains[Input]].Target = &RejectIPv4Target{Handler: reject, RejectWith: RejectIPv4WithTCPReset}
	it.ForceReplaceTable(FilterID, filter, false)

	done := make(chan bool, 1)
	go func() {
		pkt := genTCPPacket(genTCPOpts{})
		defer pkt.DecRef()
		pkt.tuple = it.connections.getConnAndUpdate(pkt, true)
		done <- !it.CheckInput(pkt, "eth0") && reject.replied
	}()
	select {
	case <-reject.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("packet did not reach INPUT REJECT")
	}

	saved := make(chan error, 1)
	go func() {
		it.beforeSave()
		close(reject.resume)
		// The test responder is process-local. Encode the state guarded by beforeSave.
		_, err := state.Save(context.Background(), io.Discard, &it.connections)
		it.resumeAfterSave()
		saved <- err
	}()
	select {
	case err := <-saved:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("INPUT REJECT blocked live save")
	}
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("expected INPUT drop and outbound reply")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reply did not finish after source resume")
	}
}

func TestRemoveStaleMasquerade(t *testing.T) {
	oldAddr := testutil.MustParse4("192.0.2.10")
	newAddr := testutil.MustParse4("192.0.2.20")
	bridgeAddr := testutil.MustParse4("172.17.0.1")
	addr := func(ip netip.Addr) []tcpip.ProtocolAddress {
		return []tcpip.ProtocolAddress{{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(ip)}}
	}
	addrs := map[tcpip.NICID][]tcpip.ProtocolAddress{1: addr(newAddr), 2: addr(bridgeAddr), 3: addr(oldAddr)}
	for _, tc := range []struct {
		name                string
		nic                 tcpip.NICID
		source              netip.Addr
		changeAddress, keep bool
	}{
		{"same address", 1, newAddr, true, true},
		{"bridge hairpin", 2, bridgeAddr, true, true},
		{"address moved", 1, oldAddr, true, false},
		{"interface gone", 4, oldAddr, true, false},
		{"explicit SNAT", 0, oldAddr, true, true},
		{"port only", 0, netip.Addr{}, false, true},
	} {
		for _, phase := range []string{"finalized", "between hooks", "concurrent finalize"} {
			t.Run(tc.name+"/"+phase, func(t *testing.T) {
				ct := NewConnTrack(faketime.NewManualClock(), rand.New(rand.NewSource(0)), nil)
				pkt := genTCPPacket(genTCPOpts{})
				defer pkt.DecRef()
				cn := ct.getConnAndUpdate(pkt, true).conn
				if tc.nic != 0 {
					cn.recordMasqueradeEgress(tc.nic)
				}
				if !cn.ConfigureNAT(PortOrIdentRange{Start: 4040, Size: 1}, tc.source, SNAT, true, tc.changeAddress) {
					t.Fatal("failed to configure source NAT")
				}
				if phase == "finalized" && !cn.finalize() {
					t.Fatal("failed to finalize before cleanup")
				}
				if phase == "concurrent finalize" {
					done := make(chan struct{})
					go func() {
						cn.finalize()
						close(done)
					}()
					ct.removeStaleMasquerade(addrs)
					<-done
				} else {
					ct.removeStaleMasquerade(addrs)
				}
				if got := cn.finalize(); got != tc.keep {
					t.Fatalf("finalize after cleanup = %t, want %t", got, tc.keep)
				}
				for _, tu := range []*tuple{&cn.original, &cn.reply} {
					got := ct.connForTID(tu.tupleID)
					if tc.keep && got != tu || !tc.keep && got != nil {
						t.Fatalf("lookup reply=%t got %p, keep=%t", tu.reply, got, tc.keep)
					}
				}
			})
		}
	}
}

func newLearningBridge() (*BridgeEndpoint, *bridgePort) {
	b := NewBridgeEndpoint(1500)
	port := &bridgePort{bridge: b, nic: &nic{id: 1, checkpointable: true}}
	b.mu.Lock()
	b.ports[port.nic.id] = port
	b.mu.Unlock()
	return b, port
}

// learn runs the learning step of bridgePort.DeliverNetworkPacket.
func learn(b *BridgeEndpoint, port *bridgePort, addr tcpip.LinkAddress) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shouldLearnLocked(port, addr) {
		b.addFDBEntryLocked(addr, port, 0)
	}
}

// TestBridgeSaveDuringLearning checks that a live checkpoint can encode a
// bridge while its ports learn new addresses.
func TestBridgeSaveDuringLearning(t *testing.T) {
	b, port := newLearningBridge()
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for i := 0; i < 100000; i++ {
			select {
			case <-done:
				return
			default:
			}
			if i%1000 == 0 {
				time.Sleep(time.Millisecond)
			}
			learn(b, port, tcpip.LinkAddress([]byte{0x02, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)}))
		}
	}()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		if _, err := state.Save(context.Background(), io.Discard, b); err != nil {
			t.Fatal(err)
		}
	}
	close(done)
	<-stopped
}

// TestBridgeFDBRoundTrip checks that learned entries survive a checkpoint and
// still point at the restored port.
func TestBridgeFDBRoundTrip(t *testing.T) {
	const remote = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	b, port := newLearningBridge()
	learn(b, port, remote)
	var img bytes.Buffer
	if _, err := state.Save(context.Background(), &img, b); err != nil {
		t.Fatal(err)
	}
	var restored BridgeEndpoint
	if _, err := state.Load(context.Background(), &img, &restored); err != nil {
		t.Fatal(err)
	}
	restored.mu.RLock()
	defer restored.mu.RUnlock()
	restoredPort := restored.ports[port.nic.id]
	if restoredPort == nil {
		t.Fatalf("restored bridge has no port %d", port.nic.id)
	}
	entry, ok := restored.fdbTable[BridgeFDBKey(remote)]
	if !ok || entry.port != restoredPort {
		t.Fatalf("restored FDB entry for %s = %+v (found %t), want the restored port", remote, entry, ok)
	}
}

// TestBridgeSavesOnlyCheckpointablePorts enslaves a host FD-backed NIC to a
// sandbox bridge. Its port, FDB entries and link address must stay out of the
// checkpoint, while the running bridge keeps them.
func TestBridgeSavesOnlyCheckpointablePorts(t *testing.T) {
	const (
		vethAddr   = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0a")
		hostAddr   = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")
		behindVeth = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0c")
		behindHost = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0d")
	)
	b := NewBridgeEndpoint(1500)
	veth := &bridgePort{bridge: b, nic: &nic{id: 1, checkpointable: true}, addr: vethAddr}
	host := &bridgePort{bridge: b, nic: &nic{id: 2}, addr: hostAddr}
	b.mu.Lock()
	for _, p := range []*bridgePort{veth, host} {
		b.ports[p.nic.id] = p
	}
	b.localAddrs[vethAddr]++
	b.localAddrs[hostAddr]++
	b.addFDBEntryLocked(behindVeth, veth, 0)
	b.addFDBEntryLocked(behindHost, host, 0)
	b.mu.Unlock()

	var img bytes.Buffer
	if _, err := state.Save(context.Background(), &img, b); err != nil {
		t.Fatal(err)
	}
	var restored BridgeEndpoint
	if _, err := state.Load(context.Background(), &img, &restored); err != nil {
		t.Fatal(err)
	}

	restored.mu.RLock()
	defer restored.mu.RUnlock()
	restoredVeth := restored.ports[veth.nic.id]
	if len(restored.ports) != 1 || restoredVeth == nil {
		t.Fatalf("restored ports = %v, want only port %d", restored.ports, veth.nic.id)
	}
	if len(restored.fdbTable) != 1 || restored.fdbTable[BridgeFDBKey(behindVeth)].port != restoredVeth {
		t.Errorf("restored FDB = %v, want only %s on the restored port", restored.fdbTable, behindVeth)
	}
	if len(restored.localAddrs) != 1 || restored.localAddrs[vethAddr] != 1 {
		t.Errorf("restored local addresses = %v, want only %s", restored.localAddrs, vethAddr)
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.ports) != 2 || len(b.fdbTable) != 2 || len(b.localAddrs) != 2 {
		t.Errorf("saving changed the running bridge: ports=%d fdb=%d addrs=%d", len(b.ports), len(b.fdbTable), len(b.localAddrs))
	}
}
