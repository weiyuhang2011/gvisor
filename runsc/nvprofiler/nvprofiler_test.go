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

package nvprofiler

import (
	"slices"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/nvgpu"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvprofiling"
)

// fakeDriver treats the read ends of pipes as nvidiactl files and records
// the driver calls it receives.
type fakeDriver struct {
	mu          sync.Mutex
	calls       []string
	checkStatus uint32
}

func (d *fakeDriver) record(call string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, call)
}

func (d *fakeDriver) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

func (d *fakeDriver) isControlFile(fd int) bool {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	return err == nil && flags&unix.O_ACCMODE == unix.O_RDONLY
}

func (d *fakeDriver) checkClient(fd int, client uint32) uint32 {
	d.record("check")
	return d.checkStatus
}

func (d *fakeDriver) allocProfiler(fd int, root, parent, object, targetRoot, targetContext uint32) (uint32, uint32) {
	d.record("alloc")
	return object, nvgpu.NV_OK
}

func (d *fakeDriver) lockBoost(fd int, root, subdevice uint32) uint32 {
	d.record("boost")
	return nvgpu.NV_OK
}

// newConn serves d on a new connection and returns the sandbox's end.
func newConn(t *testing.T, d driver) int {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- serve(pair[1], d)
		unix.Close(pair[1])
	}()
	t.Cleanup(func() {
		unix.Close(pair[0])
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return pair[0]
}

// pipeFiles returns n pipe read ends, which fakeDriver accepts as control
// files, and the matching write ends.
func pipeFiles(t *testing.T, n int) (reads, writes []int) {
	t.Helper()
	for i := 0; i < n; i++ {
		var p [2]int
		if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		reads, writes = append(reads, p[0]), append(writes, p[1])
		t.Cleanup(func() { unix.Close(p[1]) })
	}
	return reads, writes
}

// exchange sends msg with fds, closes the sandbox's copies of fds, and
// returns the reply.
func exchange(t *testing.T, conn int, msg []byte, fds []int) nvprofiling.Reply {
	t.Helper()
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	if _, err := unix.SendmsgN(conn, msg, oob, nil, 0); err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		unix.Close(fd)
	}
	var b [nvprofiling.ReplySize + 1]byte
	n, _, _, _, err := unix.Recvmsg(conn, b[:], nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	reply, ok := nvprofiling.DecodeReply(b[:n])
	if !ok {
		t.Fatalf("got a %d byte reply", n)
	}
	return reply
}

func encode(r nvprofiling.Request) []byte {
	b := r.Encode()
	return b[:]
}

func TestRequests(t *testing.T) {
	profile := nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, Object: 3}
	targeted := nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, Object: 3, TargetRoot: 4, TargetContext: 5}
	boost := nvprofiling.Request{Op: nvprofiling.OpLockBoost, Root: 1, Parent: 2}
	for _, tc := range []struct {
		name        string
		msg         []byte
		files       int
		checkStatus uint32
		wantStatus  uint32
		wantHandle  uint32
		wantCalls   []string
	}{
		{name: "profile", msg: encode(profile), files: 1, wantHandle: 3, wantCalls: []string{"alloc"}},
		{name: "targeted profile", msg: encode(targeted), files: 2, wantHandle: 3, wantCalls: []string{"check", "alloc"}},
		{name: "foreign target", msg: encode(targeted), files: 2, checkStatus: nvgpu.NV_ERR_INVALID_CLIENT, wantStatus: nvgpu.NV_ERR_INVALID_CLIENT, wantCalls: []string{"check"}},
		{name: "lock boost", msg: encode(boost), files: 1, wantCalls: []string{"boost"}},
		{name: "no files", msg: encode(profile), files: 0, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "extra file", msg: encode(profile), files: 2, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "missing target file", msg: encode(targeted), files: 1, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "target without context", msg: encode(nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2, TargetRoot: 4}), files: 2, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "no root", msg: encode(nvprofiling.Request{Op: nvprofiling.OpProfile, Parent: 2}), files: 1, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "boost with object", msg: encode(nvprofiling.Request{Op: nvprofiling.OpLockBoost, Root: 1, Parent: 2, Object: 3}), files: 1, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "unknown op", msg: encode(nvprofiling.Request{Op: 99, Root: 1, Parent: 2}), files: 1, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "short request", msg: encode(profile)[:nvprofiling.RequestSize-4], files: 1, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "long request", msg: append(encode(profile), 0), files: 1, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
		{name: "too many files", msg: encode(targeted), files: nvprofiling.MaxFiles + 1, wantStatus: nvgpu.NV_ERR_INVALID_ARGUMENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &fakeDriver{checkStatus: tc.checkStatus}
			conn := newConn(t, d)
			reads, writes := pipeFiles(t, tc.files)
			reply := exchange(t, conn, tc.msg, reads)
			if reply.Status != tc.wantStatus || reply.Handle != tc.wantHandle {
				t.Errorf("got reply %+v, want status %#x handle %d", reply, tc.wantStatus, tc.wantHandle)
			}
			if got := d.recorded(); !slices.Equal(got, tc.wantCalls) {
				t.Errorf("got driver calls %v, want %v", got, tc.wantCalls)
			}
			// Every read end is closed by now, so writes fail.
			for _, w := range writes {
				if _, err := unix.Write(w, []byte{0}); err != unix.EPIPE {
					t.Errorf("write to a passed file after the reply: got %v, want EPIPE", err)
				}
			}
		})
	}
}

func TestRejectsOtherFiles(t *testing.T) {
	d := &fakeDriver{}
	conn := newConn(t, d)
	_, writes := pipeFiles(t, 1)
	fd, err := unix.Dup(writes[0])
	if err != nil {
		t.Fatal(err)
	}
	reply := exchange(t, conn, encode(nvprofiling.Request{Op: nvprofiling.OpProfile, Root: 1, Parent: 2}), []int{fd})
	if reply.Status != nvgpu.NV_ERR_INVALID_ARGUMENT {
		t.Errorf("got status %#x, want NV_ERR_INVALID_ARGUMENT", reply.Status)
	}
	if got := d.recorded(); len(got) != 0 {
		t.Errorf("got driver calls %v for a file that is not nvidiactl", got)
	}
}

func TestRulesBuild(t *testing.T) {
	program := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{{Rules: rules(3), Action: seccomp.Allow}},
	}
	if _, _, err := program.Build(); err != nil {
		t.Fatalf("building seccomp program: %v", err)
	}
}
