// Copyright 2023 The gVisor Authors.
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

package systrap

import (
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/metric"
)

var (
	subprocessPoolSize = metric.MustCreateNewUint64Metric(
		"/systrap/subprocess_pool_size",
		metric.Uint64Metadata{
			Description: "Number of idle subprocesses in the subprocess pool.",
		})
	subprocessDestroyed = metric.MustCreateNewUint64Metric(
		"/systrap/subprocess_destroyed",
		metric.Uint64Metadata{
			Cumulative:  true,
			Description: "Number of subprocesses that expired in the subprocess pool and were destroyed.",
		})
	subprocessReapFailed = metric.MustCreateNewUint64Metric(
		"/systrap/subprocess_reap_failed",
		metric.Uint64Metadata{
			Cumulative:  true,
			Description: "Number of host processes of destroyed subprocesses that could not be reaped.",
		})
	subprocessMemoryLeaked = metric.MustCreateNewUint64Metric(
		"/systrap/subprocess_memory_leaked",
		metric.Uint64Metadata{
			Cumulative:  true,
			Description: "Number of destroyed subprocesses whose shared memory was not released because their host processes could not be reaped.",
		})
)

// subprocessPool exists to solve these distinct problems:
//
// 1) Subprocesses are expensive to create, so released subprocesses are
// reused. A subprocess is reused only after all of its contexts are released.
// A subprocess that stays idle in the pool for longer than the pool TTL is
// destroyed.
//
// 2) Any seccomp filters that have been installed will apply to subprocesses
// created here. Therefore we use the intermediary (source), which is created
// on initialization of the platform.
type subprocessPool struct {
	mu     sync.Mutex
	source *subprocess
	// available stores all subprocesses that are available for reuse, in
	// the order in which they were added.
	// +checklocks:mu
	available []pooledSubprocess
}

// pooledSubprocess is a subprocess in subprocessPool.
type pooledSubprocess struct {
	s *subprocess
	// idleSince is the time at which s was added to the pool.
	idleSince time.Time
}

func (p *subprocessPool) markAvailable(s *subprocess) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Get the time under p.mu, so that p.available is sorted by
	// idleSince.
	p.available = append(p.available, pooledSubprocess{s: s, idleSince: time.Now()})
	subprocessPoolSize.Set(uint64(len(p.available)))
}

func (p *subprocessPool) fetchAvailable() *subprocess {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.available) > 0 {
		s := p.available[len(p.available)-1].s
		p.available[len(p.available)-1] = pooledSubprocess{}
		p.available = p.available[:len(p.available)-1]
		subprocessPoolSize.Set(uint64(len(p.available)))

		return s
	}
	return nil
}

// removeExpired removes the subprocesses that have been idle for longer than
// ttl at time now, and returns them. It keeps at least minIdle subprocesses.
func (p *subprocessPool) removeExpired(now time.Time, ttl time.Duration, minIdle int) []*subprocess {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for n < len(p.available)-minIdle && now.Sub(p.available[n].idleSince) > ttl {
		n++
	}
	if n == 0 {
		return nil
	}
	expired := make([]*subprocess, n)
	for i := range expired {
		expired[i] = p.available[i].s
	}
	remaining := copy(p.available, p.available[n:])
	clear(p.available[remaining:])
	p.available = p.available[:remaining]
	subprocessPoolSize.Set(uint64(len(p.available)))
	return expired
}

// destroyExpired destroys the subprocesses that have been idle for longer
// than ttl at time now, and reaps them in the background. It keeps at least
// minIdle subprocesses.
func (p *subprocessPool) destroyExpired(now time.Time, ttl time.Duration, minIdle int) {
	expired := p.removeExpired(now, ttl, minIdle)
	if len(expired) == 0 {
		return
	}
	for _, s := range expired {
		s.destroy()
	}
	sentryReaps := reapsOrphans.Load()
	go func() { // S/R-SAFE: Platform-related.
		reapMu.Lock()
		defer reapMu.Unlock()
		for _, s := range expired {
			s.reap(sentryReaps)
		}
	}()
}

// reapMu serializes the reaping of expired subprocesses, so that one slow
// batch does not overlap with the next one.
var reapMu sync.Mutex

// minIdleSubprocesses is the number of subprocesses that the pool keeps
// regardless of their idle time. Each idle subprocess keeps a stub process
// and up to maxSysmsgThreads sysmsg threads, so a CPU-proportional minimum
// retains O(N^2) host processes that expiry never reclaims.
func minIdleSubprocesses() int {
	return 2
}

// expireIdle periodically destroys the subprocesses that have been idle in p
// for longer than ttl. It never returns.
func (p *subprocessPool) expireIdle(ttl time.Duration) {
	for now := range time.Tick(max(ttl/2, time.Second)) {
		p.destroyExpired(now, ttl, minIdleSubprocesses())
	}
}
