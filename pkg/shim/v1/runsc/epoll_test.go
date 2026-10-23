// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux
// +build linux

package runsc

import (
	"context"
	"testing"
	"time"

	cgroups "github.com/containerd/cgroups/v3/cgroup1"
	cgroupstats "github.com/containerd/cgroups/v3/cgroup1/stats"
	apievents "github.com/containerd/containerd/api/events"
	coreevents "github.com/containerd/containerd/v2/core/events"
	"github.com/containerd/containerd/v2/pkg/stdio"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/shim/v1/proc"
	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
)

// fakeCgroup supplies only the cgroup operations used by the OOM monitor.
type fakeCgroup struct {
	cgroups.Cgroup
	state       cgroups.State
	fd          uintptr
	oomKills    uint64
	statErr     error
	missingStat bool
}

func (f *fakeCgroup) State() cgroups.State { return f.state }

func (f *fakeCgroup) OOMEventFD() (uintptr, error) { return f.fd, nil }

func (f *fakeCgroup) Stat(...cgroups.ErrorHandler) (*cgroupstats.Metrics, error) {
	if f.statErr != nil {
		return nil, f.statErr
	}
	if f.missingStat {
		return &cgroupstats.Metrics{}, nil
	}
	return &cgroupstats.Metrics{MemoryOomControl: &cgroupstats.MemoryOomControl{OomKill: f.oomKills}}, nil
}

// newTestEpoller returns an epoller with one live container registered on an
// eventfd, along with its publisher and that fd. The epoll fd is invalid: these
// tests never wait on it.
func newTestEpoller(t *testing.T, state cgroups.State) (*epoller, *errorPublisher, uintptr) {
	t.Helper()
	efd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Skipf("eventfd unavailable: %v", err)
	}
	fd := uintptr(efd)
	pub := &errorPublisher{}
	i := &item{id: "test", cg: &fakeCgroup{state: state}}
	e := &epoller{
		fd:        -1,
		publisher: pub,
		set: map[uintptr]*item{
			fd: i,
		},
		cgroups: map[string]*item{"test": i},
	}
	return e, pub, fd
}

// TestEpollerProcessDoesNotPanicOnPublishError verifies that an OOM publish
// failure is logged rather than fatal, whether or not an event sink is
// configured, matching runscService.forward. A panic would take down every
// container the shim serves.
func TestEpollerProcessDoesNotPanicOnPublishError(t *testing.T) {
	for _, tc := range []struct {
		name         string
		ttrpcAddress string
	}{
		{name: "no-event-sink", ttrpcAddress: ""},
		{name: "containerd", ttrpcAddress: "/run/containerd/containerd.sock.ttrpc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TTRPC_ADDRESS", tc.ttrpcAddress)

			e, pub, fd := newTestEpoller(t, cgroups.Thawed)
			t.Cleanup(func() { unix.Close(int(fd)) })
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("process() panicked on publish error: %v", r)
				}
			}()
			e.process(context.Background(), fd)
			if got := len(pub.ctxs); got != 1 {
				t.Errorf("process() published %d events, want 1", got)
			}
		})
	}
}

// TestEpollerProcessDeletedCgroup verifies that a deleted cgroup is
// unregistered without publishing.
func TestEpollerProcessDeletedCgroup(t *testing.T) {
	// No cleanup: process() closes the fd itself on this path.
	e, pub, fd := newTestEpoller(t, cgroups.Deleted)
	e.process(context.Background(), fd)
	if got := len(pub.ctxs); got != 0 {
		t.Errorf("process() published %d events for a deleted cgroup, want 0", got)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.set[fd]; ok {
		t.Error("deleted cgroup was not removed from the epoller set")
	}
}

// TestEpollerRunStopsOnEpollWaitError verifies that a permanent epoll_wait
// error stops OOM monitoring instead of panicking the shim.
func TestEpollerRunStopsOnEpollWaitError(t *testing.T) {
	// An invalid epoll fd makes epoll_wait fail with EBADF.
	e := &epoller{
		fd:        -1,
		publisher: &errorPublisher{},
		set:       make(map[uintptr]*item),
	}
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		e.run(context.Background())
	}()
	select {
	case r := <-done:
		if r != nil {
			t.Fatalf("run() panicked on epoll_wait error: %v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run() did not return on a permanent epoll_wait error")
	}
}

// registerTestCgroup registers cg with a new epoller through add.
func registerTestCgroup(t *testing.T, cg *fakeCgroup) (*epoller, *mockPublisher) {
	t.Helper()
	pub := &mockPublisher{}
	e, err := newOOMEpoller(pub)
	if err != nil {
		t.Fatalf("newOOMEpoller: %v", err)
	}
	t.Cleanup(func() { e.Close() })
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	cg.state, cg.fd = cgroups.Thawed, uintptr(fd)
	if err := e.add("test", cg); err != nil {
		t.Fatalf("add: %v", err)
	}
	return e, pub
}

// TestEpollerIsOOM verifies that only kills recorded since add count, and that
// a kill already announced by the eventfd path is not announced again.
func TestEpollerIsOOM(t *testing.T) {
	for _, tc := range []struct {
		name        string
		before      uint64
		beforeErr   error
		after       uint64
		statErr     error
		missingStat bool
		notified    bool
		publishErr  bool
		want        oomStatus
	}{
		{name: "new-kill", after: 1, want: oomKilledUnpublished},
		{name: "new-kill-notified", after: 1, notified: true, want: oomKilledPublished},
		{name: "new-kill-publish-failed", after: 1, notified: true, publishErr: true, want: oomKilledUnpublished},
		{name: "new-kill-after-earlier-kills", before: 4, after: 5, want: oomKilledUnpublished},
		{name: "earlier-kills-only", before: 4, after: 4, want: oomNotKilled},
		{name: "notified-without-kill", notified: true, want: oomNotKilled},
		{name: "unknown-baseline", beforeErr: unix.EIO, after: 1, want: oomNotKilled},
		{name: "stat-failed", after: 1, statErr: unix.EIO, want: oomNotKilled},
		{name: "missing-oom-stat", missingStat: true, want: oomNotKilled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := &fakeCgroup{oomKills: tc.before, statErr: tc.beforeErr}
			e, pub := registerTestCgroup(t, cg)
			cg.oomKills, cg.statErr, cg.missingStat = tc.after, tc.statErr, tc.missingStat
			if tc.notified {
				if tc.publishErr {
					e.publisher = &errorPublisher{}
				}
				e.process(context.Background(), cg.fd)
			}
			if got := e.isOOM("test"); got != tc.want {
				t.Errorf("isOOM = %v, want %v", got, tc.want)
			}
			if got := e.isOOM("test"); got != oomNotKilled {
				t.Errorf("second isOOM = %v, want %v", got, oomNotKilled)
			}
			published := pub.eventCount()
			e.process(context.Background(), cg.fd)
			if got := pub.eventCount(); got != published {
				t.Errorf("process after exit published %d events, want 0", got-published)
			}
		})
	}
}

// gatedPublisher blocks Publish until release is closed.
type gatedPublisher struct {
	mockPublisher
	entered chan struct{}
	release chan struct{}
}

func (p *gatedPublisher) Publish(ctx context.Context, topic string, event coreevents.Event) error {
	close(p.entered)
	<-p.release
	return p.mockPublisher.Publish(ctx, topic, event)
}

// TestEpollerIsOOMDuringPublish verifies that a TaskOOM still being published
// is reported as unpublished.
func TestEpollerIsOOMDuringPublish(t *testing.T) {
	cg := &fakeCgroup{}
	e, _ := registerTestCgroup(t, cg)
	cg.oomKills = 1
	pub := &gatedPublisher{entered: make(chan struct{}), release: make(chan struct{})}
	e.publisher = pub
	done := make(chan struct{})
	go func() {
		e.process(context.Background(), cg.fd)
		close(done)
	}()
	<-pub.entered
	got := e.isOOM("test")
	close(pub.release)
	<-done
	if got != oomKilledUnpublished {
		t.Errorf("isOOM = %v, want %v", got, oomKilledUnpublished)
	}
}

// TestHandleExitV1OOMExitStatus verifies that an OOM-killed sandbox exits
// with 137 and exactly one TaskOOM, whichever path announces it.
func TestHandleExitV1OOMExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name       string
		notified   bool
		exitStatus int
		wantStatus int
	}{
		{name: "exit-first", exitStatus: proc.InternalErrorCode, wantStatus: 137},
		{name: "notification-first", notified: true, exitStatus: proc.InternalErrorCode, wantStatus: 137},
		{name: "real-exit-status-preserved", exitStatus: 2, wantStatus: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cg := &fakeCgroup{oomKills: 3}
			e, pub := registerTestCgroup(t, cg)
			cg.oomKills++
			ctx := context.Background()
			if tc.notified {
				e.process(ctx, cg.fd)
			}
			init := proc.New("test", &runsccmd.Runsc{Command: "/nonexistent/runsc"}, stdio.Stdio{})
			init.Platform = nopPlatform{}
			s := &runscService{
				events:     make(chan any, 4),
				containers: map[string]*Container{"test": {ID: "test", task: init}},
				oomPoller:  e,
			}
			containerID, p := s.findProcess("test")
			s.handleExit(ctx, proc.Exit{ID: "test", Status: tc.exitStatus, Timestamp: time.Now()}, containerID, p)
			if got := init.ExitStatus(); got != tc.wantStatus {
				t.Errorf("init exit status = %d, want %d", got, tc.wantStatus)
			}
			close(s.events)
			var ooms, exits int
			for ev := range s.events {
				switch ev := ev.(type) {
				case *apievents.TaskOOM:
					ooms++
				case *apievents.TaskExit:
					exits++
					if ev.ExitStatus != uint32(tc.wantStatus) {
						t.Errorf("TaskExit status = %d, want %d", ev.ExitStatus, tc.wantStatus)
					}
				}
			}
			if exits != 1 {
				t.Errorf("TaskExit events = %d, want 1", exits)
			}
			if got := ooms + pub.eventCount(); got != 1 {
				t.Errorf("TaskOOM events = %d, want 1", got)
			}
		})
	}
}
