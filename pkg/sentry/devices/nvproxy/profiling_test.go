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

package nvproxy

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvprofiling"
)

// newProfilingTestPeer returns a client and the runsc-nvprofiler end of its
// connection.
func newProfilingTestPeer(t *testing.T) (*ProfilingClient, int) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProfilingClient(pair[0])
	t.Cleanup(func() {
		p.Close()
		unix.Close(pair[1])
	})
	return p, pair[1]
}

// shortTimeout makes requests time out quickly for the duration of t.
func shortTimeout(t *testing.T) {
	old := profilingTimeout
	profilingTimeout = 100 * time.Millisecond
	t.Cleanup(func() { profilingTimeout = old })
}

// receive reads one request on the runsc-nvprofiler end and closes its files.
func receive(t *testing.T, peer int) (nvprofiling.Request, int) {
	t.Helper()
	buf := make([]byte, nvprofiling.RequestSize)
	oob := make([]byte, unix.CmsgSpace(4*nvprofiling.MaxFiles))
	n, oobn, _, _, err := unix.Recvmsg(peer, buf, oob, 0)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			t.Fatal(err)
		}
		for _, fd := range fds {
			unix.Close(fd)
		}
		files += len(fds)
	}
	r, ok := nvprofiling.DecodeRequest(buf[:n])
	if !ok {
		t.Fatalf("got a %d byte request", n)
	}
	return r, files
}

// testFDs returns n open files to pass to runsc-nvprofiler.
func testFDs(t *testing.T, n int) []int {
	t.Helper()
	var fds []int
	for i := 0; i < n; i++ {
		var p [2]int
		if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		fds = append(fds, p[0])
		t.Cleanup(func() {
			unix.Close(p[0])
			unix.Close(p[1])
		})
	}
	return fds
}

func TestProfilingCall(t *testing.T) {
	c, peer := newProfilingTestPeer(t)
	want := nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, Object: 3, TargetRoot: 4, TargetContext: 5}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r, files := receive(t, peer)
		if r != want || files != 2 {
			t.Errorf("runsc-nvprofiler got request %+v with %d files, want %+v with 2", r, files, want)
		}
		b := nvprofiling.Reply{Status: nvgpu.NV_OK, Handle: 3}.Encode()
		if _, err := unix.SendmsgN(peer, b[:], nil, nil, 0); err != nil {
			t.Errorf("sending reply: %v", err)
		}
	}()
	reply, sent, err := c.call(want, testFDs(t, 2))
	<-done
	if err != nil || !sent || reply.Status != nvgpu.NV_OK || reply.Handle != 3 {
		t.Errorf("call() = %+v, %t, %v; want handle 3, sent, no error", reply, sent, err)
	}
}

func TestProfilingBadReplies(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
		file  bool
		close bool
	}{
		{name: "short reply", reply: make([]byte, nvprofiling.ReplySize-1)},
		{name: "long reply", reply: make([]byte, nvprofiling.ReplySize+1)},
		{name: "reply with a file", reply: make([]byte, nvprofiling.ReplySize), file: true},
		{name: "runsc-nvprofiler exited", close: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shortTimeout(t)
			c, peer := newProfilingTestPeer(t)
			done := make(chan struct{})
			go func() {
				defer close(done)
				receive(t, peer)
				if tc.close {
					unix.Shutdown(peer, unix.SHUT_RDWR)
					return
				}
				var oob []byte
				if tc.file {
					oob = unix.UnixRights(testFDs(t, 1)...)
				}
				if _, err := unix.SendmsgN(peer, tc.reply, oob, nil, 0); err != nil {
					t.Errorf("sending reply: %v", err)
				}
			}()
			_, sent, err := c.call(nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, Object: 3}, testFDs(t, 1))
			<-done
			if err == nil || !sent {
				t.Errorf("call() = sent %t, error %v; want sent and an error", sent, err)
			}
			// A failed request closes the connection.
			if _, sent, err := c.call(nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, Object: 3}, testFDs(t, 1)); err != unix.EIO || sent {
				t.Errorf("call() after a failure = sent %t, error %v; want EIO before sending", sent, err)
			}
		})
	}
}

func TestProfilingTimeout(t *testing.T) {
	shortTimeout(t)
	c, peer := newProfilingTestPeer(t)
	_, sent, err := c.call(nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, Object: 3}, testFDs(t, 1))
	if err != unix.ETIMEDOUT || !sent {
		t.Errorf("call() to an unresponsive runsc-nvprofiler = sent %t, error %v; want sent, ETIMEDOUT", sent, err)
	}
	// The connection is closed, so that a late reply cannot answer a later
	// request.
	var b [1]byte
	if n, _, _, _, err := unix.Recvmsg(peer, b[:], nil, unix.MSG_DONTWAIT|unix.MSG_PEEK); err != nil || n == 0 {
		t.Fatalf("expected the request in the queue of runsc-nvprofiler, got %d, %v", n, err)
	}
	receive(t, peer)
	if n, _, _, _, err := unix.Recvmsg(peer, b[:], nil, unix.MSG_DONTWAIT); n != 0 || err != nil {
		t.Errorf("got %d, %v from the runsc-nvprofiler end, want EOF", n, err)
	}
}

func TestProfilingQueueTimeout(t *testing.T) {
	shortTimeout(t)
	c, _ := newProfilingTestPeer(t)
	c.turn <- struct{}{}
	_, sent, err := c.call(nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, Object: 3}, testFDs(t, 1))
	<-c.turn
	if err != unix.ETIMEDOUT || sent {
		t.Errorf("call() while the connection is busy = sent %t, error %v; want ETIMEDOUT before sending", sent, err)
	}
	if c.fd < 0 {
		t.Error("a request that was never sent closed the connection")
	}
}

func TestProfilingCallWhileSaving(t *testing.T) {
	c, peer := newProfilingTestPeer(t)
	r := nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, Object: 3}
	c.setSaving(true)
	if _, sent, err := c.call(r, testFDs(t, 1)); err != unix.EBUSY || sent {
		t.Errorf("call() while saving = sent %t, error %v; want EBUSY before sending", sent, err)
	}
	c.setSaving(false)
	done := make(chan struct{})
	go func() {
		defer close(done)
		receive(t, peer)
		b := nvprofiling.Reply{Status: nvgpu.NV_OK, Handle: 3}.Encode()
		if _, err := unix.SendmsgN(peer, b[:], nil, nil, 0); err != nil {
			t.Errorf("sending reply: %v", err)
		}
	}()
	_, _, err := c.call(r, testFDs(t, 1))
	<-done
	if err != nil {
		t.Errorf("call() after the save = %v, want no error", err)
	}
}

func TestSetSavingWaitsForRequest(t *testing.T) {
	c, _ := newProfilingTestPeer(t)
	c.turn <- struct{}{}
	done := make(chan struct{})
	go func() {
		c.setSaving(true)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("setSaving returned during a request")
	case <-time.After(50 * time.Millisecond):
	}
	<-c.turn
	<-done
}

// fakeFile counts references.
type fakeFile struct {
	refs    int
	closing bool
}

func (f *fakeFile) TryIncRef() bool {
	if f.closing {
		return false
	}
	f.refs++
	return true
}

func (f *fakeFile) DecRef(context.Context) { f.refs-- }

func TestReleaseFiles(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		sent     bool
		err      error
		wantRefs int
	}{
		{name: "reply", sent: true, wantRefs: 0},
		{name: "not sent", err: unix.EPIPE, wantRefs: 0},
		{name: "outcome unknown", sent: true, err: unix.ETIMEDOUT, wantRefs: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeFile{}
			files := []heldFile{f}
			if !holdFiles(ctx, files) {
				t.Fatal("holdFiles failed")
			}
			releaseFiles(ctx, files, tc.sent, tc.err)
			if f.refs != tc.wantRefs {
				t.Errorf("got %d references left, want %d", f.refs, tc.wantRefs)
			}
		})
	}
}

func TestHoldFilesRollsBack(t *testing.T) {
	held, closing := &fakeFile{}, &fakeFile{closing: true}
	if holdFiles(context.Background(), []heldFile{held, closing}) {
		t.Fatal("holdFiles succeeded for a file that is being released")
	}
	if held.refs != 0 {
		t.Errorf("got %d references left on the first file, want 0", held.refs)
	}
}

func TestHasProfilerFromNVProfiler(t *testing.T) {
	client := &rootClient{resources: map[nvgpu.Handle]*object{
		{Val: 1}: {class: nvgpu.NV01_ROOT},
		{Val: 2}: {class: nvgpu.MAXWELL_PROFILER_DEVICE},
	}}
	plain := &rootClient{resources: map[nvgpu.Handle]*object{{Val: 1}: {class: nvgpu.NV01_ROOT}}}
	withNVProfiler := &nvproxy{profiling: &ProfilingClient{fd: -1}}
	if !hasProfilerFromNVProfiler(withNVProfiler, client) {
		t.Error("a profiler from runsc-nvprofiler was not found")
	}
	if hasProfilerFromNVProfiler(withNVProfiler, plain) {
		t.Error("found a profiler in a client without one")
	}
	if hasProfilerFromNVProfiler(&nvproxy{}, client) {
		t.Error("found a profiler from runsc-nvprofiler in a sandbox without it")
	}
}

func TestHoldProfilersForSave(t *testing.T) {
	p, _ := newProfilingTestPeer(t)
	nvp := &nvproxy{profiling: p, clients: map[nvgpu.Handle]*rootClient{
		{Val: 1}: {resources: map[nvgpu.Handle]*object{{Val: 1}: {class: nvgpu.NV01_ROOT}}},
	}}
	release, err := nvp.holdProfilersForSave()
	if err != nil {
		t.Fatalf("holdProfilersForSave() without a profiler = %v", err)
	}
	if !p.saving {
		t.Error("runsc-nvprofiler serves requests during the save")
	}
	release()
	if p.saving {
		t.Error("requests to runsc-nvprofiler still fail after the save")
	}
	nvp.clients[nvgpu.Handle{Val: 2}] = &rootClient{resources: map[nvgpu.Handle]*object{{Val: 2}: {class: nvgpu.MAXWELL_PROFILER_DEVICE}}}
	if _, err := nvp.holdProfilersForSave(); err == nil {
		t.Error("holdProfilersForSave() with a profiler from runsc-nvprofiler succeeded")
	}
	if p.saving {
		t.Error("a rejected save left requests to runsc-nvprofiler failing")
	}
}
