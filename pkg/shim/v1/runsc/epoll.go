// Copyright 2018 The containerd Authors.
// Copyright 2018 The gVisor Authors.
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
	"fmt"
	"sync"

	cgroups "github.com/containerd/cgroups/v3/cgroup1"
	"github.com/containerd/containerd/v2/core/events"
	"github.com/containerd/containerd/v2/core/runtime"
	"github.com/containerd/log"
	"golang.org/x/sys/unix"
)

func newOOMEpoller(publisher events.Publisher) (*epoller, error) {
	fd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return &epoller{
		fd:        fd,
		publisher: publisher,
		set:       make(map[uintptr]*item),
		cgroups:   make(map[string]*item),
	}, nil
}

type epoller struct {
	mu sync.Mutex

	fd        int
	publisher events.Publisher

	// +checklocks:mu
	set map[uintptr]*item

	// cgroups holds the containers that have not exited yet, keyed by id.
	// +checklocks:mu
	cgroups map[string]*item
}

type item struct {
	id string
	cg cgroups.Cgroup
	// base is the cgroup's oom_kill count when the container was added.
	// baseKnown is false if that count could not be read.
	base      uint64
	baseKnown bool
	// notified is set once process has published a TaskOOM for this
	// container. Protected by epoller.mu.
	notified bool
}

func (e *epoller) Close() error {
	return unix.Close(e.fd)
}

func (e *epoller) run(ctx context.Context) {
	var events [128]unix.EpollEvent
	for {
		select {
		case <-ctx.Done():
			e.Close()
			return
		default:
			n, err := unix.EpollWait(e.fd, events[:], -1)
			if err != nil {
				if err == unix.EINTR || err == unix.EAGAIN {
					continue
				}
				// The remaining errors (EBADF, EFAULT, EINVAL) are permanent, so
				// retrying would spin. Stop reporting OOM events rather than exit
				// the shim, which would take down every container it serves.
				log.L.WithError(err).Error("cgroups: epoll wait failed, no longer reporting OOM events")
				return
			}
			for i := 0; i < n; i++ {
				e.process(ctx, uintptr(events[i].Fd))
			}
		}
	}
}

// +checklocksexclude:e.mu
func (e *epoller) add(id string, cgx any) error {
	cg, ok := cgx.(cgroups.Cgroup)
	if !ok {
		return fmt.Errorf("expected cgroups.Cgroup, got: %T", cgx)
	}
	i := &item{id: id, cg: cg}
	if count, err := readV1OOMKill(cg); err != nil {
		log.L.WithError(err).Warningf("Failed to read OOM kill count; OOM kills will not be reported at exit, id: %q", id)
	} else {
		i.base, i.baseKnown = count, true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	fd, err := cg.OOMEventFD()
	if err != nil {
		return err
	}
	event := unix.EpollEvent{
		Fd:     int32(fd),
		Events: unix.EPOLLHUP | unix.EPOLLIN | unix.EPOLLERR,
	}
	if err := unix.EpollCtl(e.fd, unix.EPOLL_CTL_ADD, int(fd), &event); err != nil {
		unix.Close(int(fd))
		return err
	}
	e.set[fd] = i
	e.cgroups[id] = i
	return nil
}

// readV1OOMKill returns the oom_kill count from the cgroup's memory.oom_control.
func readV1OOMKill(cg cgroups.Cgroup) (uint64, error) {
	stats, err := cg.Stat(cgroups.IgnoreNotExist)
	if err != nil {
		return 0, err
	}
	if stats == nil || stats.MemoryOomControl == nil {
		return 0, fmt.Errorf("memory OOM statistics unavailable")
	}
	return stats.MemoryOomControl.OomKill, nil
}

// isOOM compares the cgroup's oom_kill count with base and stops tracking the
// container, after which process no longer publishes for it.
//
// +checklocksexclude:e.mu
func (e *epoller) isOOM(id string) oomStatus {
	e.mu.Lock()
	i, ok := e.cgroups[id]
	delete(e.cgroups, id)
	notified := ok && i.notified
	e.mu.Unlock()
	if !ok {
		return oomNotKilled
	}
	count, err := readV1OOMKill(i.cg)
	if err != nil {
		log.L.WithError(err).Warningf("Failed to read OOM kill count for OOM check, id: %q", id)
		return oomNotKilled
	}
	switch {
	case !i.baseKnown || count <= i.base:
		return oomNotKilled
	case notified:
		return oomKilledPublished
	default:
		return oomKilledUnpublished
	}
}

// +checklocksexclude:e.mu
func (e *epoller) process(ctx context.Context, fd uintptr) {
	flush(fd)
	e.mu.Lock()
	i, ok := e.set[fd]
	if !ok {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	if i.cg.State() == cgroups.Deleted {
		e.mu.Lock()
		delete(e.set, fd)
		e.mu.Unlock()
		unix.Close(int(fd))
		return
	}
	e.mu.Lock()
	tracked := e.cgroups[i.id] == i
	e.mu.Unlock()
	if !tracked {
		return
	}
	if err := e.publisher.Publish(ctx, runtime.TaskOOMEventTopic, &TaskOOM{
		ContainerID: i.id,
	}); err != nil {
		// Not fatal, as in runscService.forward: the publisher has already
		// queued the event for retry.
		log.L.WithError(err).Warningf("Failed to publish OOM event, id: %q", i.id)
		return
	}
	e.mu.Lock()
	i.notified = true
	e.mu.Unlock()
}

func flush(fd uintptr) error {
	var buf [8]byte
	_, err := unix.Read(int(fd), buf[:])
	return err
}
