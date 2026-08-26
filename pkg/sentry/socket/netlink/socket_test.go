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

package netlink

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/syserr"
)

// fakeConnectedEndpoint implements transport.Sender for tests,
// recording each datagram passed to Send. If failAt >= 0, the Send call that
// would be recorded at that index instead fails with ErrWouldBlock,
// emulating a full receive queue.
type fakeConnectedEndpoint struct {
	transport.Sender
	sends  [][][]byte
	failAt int
}

func (f *fakeConnectedEndpoint) Send(_ context.Context, data [][]byte, _ transport.ControlMessages, _ transport.Address) (int64, bool, *syserr.Error) {
	if f.failAt >= 0 && len(f.sends) == f.failAt {
		return 0, false, syserr.ErrWouldBlock
	}
	f.sends = append(f.sends, data)
	var n int64
	for _, b := range data {
		n += int64(len(b))
	}
	return n, false, nil
}

func (f *fakeConnectedEndpoint) NotifyDataReady() {}

// netlinkHeaderSize is the size of linux.NetlinkMessageHeader.
const netlinkHeaderSize = 16

// addMessage appends a message that finalizes to totalLen bytes to ms.
// totalLen must be 4-byte aligned and larger than the netlink header.
func addMessage(ms *nlmsg.MessageSet, totalLen int) {
	m := ms.AddMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWLINK})
	payload := primitive.ByteSlice(make([]byte, totalLen-netlinkHeaderSize))
	m.Put(&payload)
}

// datagramLen returns the total byte count of a datagram.
func datagramLen(datagram [][]byte) int {
	n := 0
	for _, b := range datagram {
		n += len(b)
	}
	return n
}

// parseDatagram concatenates the datagram's buffers and parses all netlink
// message headers from it.
func parseDatagram(t *testing.T, datagram [][]byte) []linux.NetlinkMessageHeader {
	t.Helper()
	var buf []byte
	for _, b := range datagram {
		buf = append(buf, b...)
	}
	var hdrs []linux.NetlinkMessageHeader
	for len(buf) > 0 {
		msg, rest, ok := nlmsg.ParseMessage(buf)
		if !ok {
			t.Fatalf("ParseMessage failed with %d bytes remaining", len(buf))
		}
		hdrs = append(hdrs, msg.Header())
		buf = rest
	}
	return hdrs
}

func TestSendResponseNonMultiSingleDatagram(t *testing.T) {
	ctx := context.Background()
	ms := nlmsg.NewMessageSet(123 /* portID */, 7 /* seq */)
	addMessage(ms, 100)
	addMessage(ms, 200)
	addMessage(ms, 300)

	f := &fakeConnectedEndpoint{failAt: -1}
	s := &Socket{connection: f}
	if err := s.SendResponse(ctx, ms); err != nil {
		t.Fatalf("SendResponse failed: %v", err)
	}

	// Non-multipart responses keep the historical single-datagram
	// behavior, with no NLMSG_DONE.
	if len(f.sends) != 1 {
		t.Fatalf("got %d datagrams, want 1", len(f.sends))
	}
	hdrs := parseDatagram(t, f.sends[0])
	if len(hdrs) != 3 {
		t.Fatalf("got %d messages, want 3", len(hdrs))
	}
	for i, hdr := range hdrs {
		if hdr.Type != linux.RTM_NEWLINK {
			t.Errorf("message %d type = %d, want RTM_NEWLINK", i, hdr.Type)
		}
		if hdr.Flags&linux.NLM_F_MULTI != 0 {
			t.Errorf("message %d unexpectedly has NLM_F_MULTI set", i)
		}
		if hdr.Seq != 7 || hdr.PortID != 123 {
			t.Errorf("message %d seq/portID = %d/%d, want 7/123", i, hdr.Seq, hdr.PortID)
		}
	}
}

func TestSendResponseMultiSplit(t *testing.T) {
	ctx := context.Background()
	ms := nlmsg.NewMessageSet(123 /* portID */, 7 /* seq */)
	ms.Multi = true
	// 10 x 500 bytes = 5000 bytes of messages: split into datagrams of 7
	// and 3 messages (7*500 = 3500 <= 3776; +500 would exceed it).
	for i := 0; i < 10; i++ {
		addMessage(ms, 500)
	}

	f := &fakeConnectedEndpoint{failAt: -1}
	s := &Socket{connection: f}
	if err := s.SendResponse(ctx, ms); err != nil {
		t.Fatalf("SendResponse failed: %v", err)
	}

	if len(f.sends) != 3 {
		t.Fatalf("got %d datagrams, want 3 (2 dump + NLMSG_DONE)", len(f.sends))
	}

	// Dump datagrams respect nlmsgGoodSize, preserve order, and carry
	// NLM_F_MULTI with the message set's Seq/PortID.
	wantMsgs := []int{7, 3}
	for i := 0; i < 2; i++ {
		if n := datagramLen(f.sends[i]); n > nlmsgGoodSize {
			t.Errorf("dump datagram %d is %d bytes, exceeds nlmsgGoodSize %d", i, n, nlmsgGoodSize)
		}
		hdrs := parseDatagram(t, f.sends[i])
		if len(hdrs) != wantMsgs[i] {
			t.Fatalf("dump datagram %d has %d messages, want %d", i, len(hdrs), wantMsgs[i])
		}
		for j, hdr := range hdrs {
			if hdr.Type != linux.RTM_NEWLINK {
				t.Errorf("datagram %d message %d type = %d, want RTM_NEWLINK", i, j, hdr.Type)
			}
			if hdr.Flags&linux.NLM_F_MULTI == 0 {
				t.Errorf("datagram %d message %d lacks NLM_F_MULTI", i, j)
			}
			if hdr.Seq != 7 || hdr.PortID != 123 {
				t.Errorf("datagram %d message %d seq/portID = %d/%d, want 7/123", i, j, hdr.Seq, hdr.PortID)
			}
		}
	}

	// NLMSG_DONE terminates the dump in its own datagram.
	doneHdrs := parseDatagram(t, f.sends[2])
	if len(doneHdrs) != 1 || doneHdrs[0].Type != linux.NLMSG_DONE {
		t.Fatalf("last datagram = %+v, want a single NLMSG_DONE", doneHdrs)
	}
	if doneHdrs[0].Seq != 7 || doneHdrs[0].PortID != 123 {
		t.Errorf("NLMSG_DONE seq/portID = %d/%d, want 7/123", doneHdrs[0].Seq, doneHdrs[0].PortID)
	}
}

func TestSendResponseQueueFullReturnsENOBUFS(t *testing.T) {
	ctx := context.Background()
	ms := nlmsg.NewMessageSet(123 /* portID */, 7 /* seq */)
	ms.Multi = true
	for i := 0; i < 10; i++ {
		addMessage(ms, 500)
	}

	// The second dump datagram hits a full receive queue. The dump must
	// abort with ENOBUFS instead of silently dropping the remaining
	// datagrams and NLMSG_DONE.
	f := &fakeConnectedEndpoint{failAt: 1}
	s := &Socket{connection: f}
	err := s.SendResponse(ctx, ms)
	if err != syserr.ErrNoBufferSpace {
		t.Fatalf("SendResponse returned %v, want ENOBUFS", err)
	}
	if len(f.sends) != 1 {
		t.Errorf("got %d successful sends, want 1 (dump aborted at first full queue)", len(f.sends))
	}
}
