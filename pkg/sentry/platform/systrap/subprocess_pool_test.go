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

package systrap

import (
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/sysmsg"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

func TestRemoveExpired(t *testing.T) {
	const ttl = time.Minute
	base := time.Now()
	subprocs := []*subprocess{{}, {}, {}, {}}
	newPool := func() *subprocessPool {
		p := &subprocessPool{}
		for i, s := range subprocs {
			p.available = append(p.available, pooledSubprocess{s: s, idleSince: base.Add(time.Duration(i) * time.Second)})
		}
		return p
	}

	for _, tc := range []struct {
		name        string
		now         time.Time
		minIdle     int
		wantExpired int
	}{
		{name: "none expired", now: base.Add(ttl), minIdle: 0, wantExpired: 0},
		{name: "oldest two expired", now: base.Add(ttl + 1500*time.Millisecond), minIdle: 0, wantExpired: 2},
		{name: "all expired", now: base.Add(2 * ttl), minIdle: 0, wantExpired: 4},
		{name: "all expired with minIdle", now: base.Add(2 * ttl), minIdle: 3, wantExpired: 1},
		{name: "minIdle above pool size", now: base.Add(2 * ttl), minIdle: 10, wantExpired: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPool()
			expired := p.removeExpired(tc.now, ttl, tc.minIdle)
			if len(expired) != tc.wantExpired {
				t.Fatalf("removeExpired returned %d subprocesses, want %d", len(expired), tc.wantExpired)
			}
			for i, s := range expired {
				if s != subprocs[i] {
					t.Errorf("expired[%d] is not the subprocess with index %d", i, i)
				}
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if got, want := len(p.available), len(subprocs)-tc.wantExpired; got != want {
				t.Fatalf("pool size = %d, want %d", got, want)
			}
			for i, ps := range p.available {
				if ps.s != subprocs[tc.wantExpired+i] {
					t.Errorf("available[%d] is not the subprocess with index %d", i, tc.wantExpired+i)
				}
			}
		})
	}
}

func newTestSystrap(tb testing.TB) *Systrap {
	tb.Helper()
	s, err := New(platform.Options{
		DisableSyscallPatching: true,
		DisableFastPath:        true,
	})
	if err != nil {
		tb.Fatalf("failed to create Systrap platform: %v", err)
	}
	return s
}

// useEmptyPool empties globalPool until the end of the test.
func useEmptyPool(tb testing.TB) {
	globalPool.mu.Lock()
	saved := globalPool.available
	globalPool.available = nil
	globalPool.mu.Unlock()
	tb.Cleanup(func() {
		globalPool.mu.Lock()
		defer globalPool.mu.Unlock()
		globalPool.available = append(saved, globalPool.available...)
	})
}

func poolLen() int {
	globalPool.mu.Lock()
	defer globalPool.mu.Unlock()
	return len(globalPool.available)
}

// isMapped returns true if the page at addr is mapped in the current process.
func isMapped(addr uintptr) bool {
	var vec [1]byte
	_, _, errno := unix.Syscall(unix.SYS_MINCORE, addr, hostarch.PageSize, uintptr(unsafe.Pointer(&vec[0])))
	return errno != unix.ENOMEM
}

// waitUnmapped waits until the page at addr is unmapped.
func waitUnmapped(addr uintptr) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if !isMapped(addr) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// waitChildrenGone waits until all processes cloned from the stub process of
// sp no longer exist.
func waitChildrenGone(t *testing.T, sp *subprocess) {
	t.Helper()
	sp.syscallThreadMu.Lock()
	childTIDs := append([]int32(nil), sp.childTIDs...)
	sp.syscallThreadMu.Unlock()
	for _, child := range childTIDs {
		if !waitGone(child) {
			t.Errorf("child process %d still exists", child)
		}
	}
}

// waitRequestGoroutineIdle waits until the request goroutine is not
// attaching or detaching a thread. Killing a stub while detach() waits for
// its first seccomp notification can panic detach() or leave a child in a
// ptrace stop that reap cannot collect.
func waitRequestGoroutineIdle(sp *subprocess) {
	sp.syscallThreadMu.Lock()
	sp.syscallThreadMu.Unlock()
}

// waitSeccompNotifyClosed waits until the request goroutine of sp closes the
// seccomp notify FD. The field is guarded by syscallThreadMu. Callers must
// check that the FD was installed before the subprocess is destroyed.
func waitSeccompNotifyClosed(t *testing.T, sp *subprocess) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; {
		sp.syscallThreadMu.Lock()
		closed := sp.syscallThread.seccompNotify.Load() < 0
		sp.syscallThreadMu.Unlock()
		if closed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("seccomp notify FD was not closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// requireSeccompNotify checks that sp installed a seccomp notify FD, so that
// waitSeccompNotifyClosed can verify that the production cleanup ran.
func requireSeccompNotify(t *testing.T, sp *subprocess) {
	t.Helper()
	sp.syscallThreadMu.Lock()
	installed := sp.syscallThread.seccompNotify.Load() >= 0
	sp.syscallThreadMu.Unlock()
	if !installed {
		t.Fatal("seccomp notify FD was not installed; cannot verify FD cleanup")
	}
}

// waitGone waits until the process pid no longer exists.
func waitGone(pid int32) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if err := unix.Kill(int(pid), 0); err == unix.ESRCH {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func TestSubprocessPoolExpire(t *testing.T) {
	s := newTestSystrap(t)
	useEmptyPool(t)

	const count = 3
	var subprocs []*subprocess
	for i := 0; i < count; i++ {
		as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			t.Fatalf("NewAddressSpace failed: %v", err)
		}
		subprocs = append(subprocs, as.(*subprocess))
	}
	for _, sp := range subprocs {
		sp.Release()
	}
	destroyedBefore := subprocessDestroyed.Value()

	type sharedAddrs struct {
		threadContextRegion, contextQueue, syscallMsg uintptr
	}
	addrs := make(map[*subprocess]sharedAddrs)
	for _, sp := range subprocs {
		addrs[sp] = sharedAddrs{sp.threadContextRegion, uintptr(unsafe.Pointer(sp.contextQueue)), sp.syscallThread.sentryAddr}
	}
	for _, sp := range subprocs[:count-1] {
		requireSeccompNotify(t, sp)
	}

	// Keep one subprocess and destroy the others.
	globalPool.destroyExpired(time.Now().Add(time.Hour), time.Minute, 1)

	if got, want := poolLen(), 1; got != want {
		t.Errorf("pool size = %d, want %d", got, want)
	}
	if got, want := subprocessPoolSize.Value(), uint64(1); got != want {
		t.Errorf("subprocess_pool_size = %d, want %d", got, want)
	}
	if got, want := subprocessDestroyed.Value()-destroyedBefore, uint64(count-1); got != want {
		t.Errorf("destroyed %d subprocesses, want %d", got, want)
	}

	// The last released subprocess stays in the pool.
	if !subprocs[count-1].alive() {
		t.Errorf("pooled subprocess is dead")
	}
	for _, sp := range subprocs[:count-1] {
		if !sp.dead.Load() {
			t.Errorf("destroyed subprocess is not marked dead")
		}
		select {
		case _, ok := <-sp.requests:
			if ok {
				t.Errorf("unexpected request on a destroyed subprocess")
			}
		case <-time.After(10 * time.Second):
			t.Errorf("requests channel of destroyed subprocess is open")
		}
		if tid := sp.syscallThread.thread.tid; !waitGone(tid) {
			t.Errorf("stub process %d still exists", tid)
		}
		waitChildrenGone(t, sp)
		if !waitUnmapped(addrs[sp].threadContextRegion) {
			t.Errorf("thread context region is still mapped")
		}
		if isMapped(addrs[sp].contextQueue) {
			t.Errorf("context queue is still mapped")
		}
		if isMapped(addrs[sp].syscallMsg) {
			t.Errorf("syscall thread message is still mapped")
		}
		waitSeccompNotifyClosed(t, sp)
	}
}

func TestSubprocessPoolKeepsRecent(t *testing.T) {
	s := newTestSystrap(t)
	useEmptyPool(t)

	as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("NewAddressSpace failed: %v", err)
	}
	as.Release()

	globalPool.destroyExpired(time.Now(), time.Minute, 0)
	if got, want := poolLen(), 1; got != want {
		t.Errorf("pool size = %d, want %d", got, want)
	}
	if !as.(*subprocess).alive() {
		t.Errorf("pooled subprocess is dead")
	}
}

func TestSubprocessDestroyKeepsMemoryOfUnconfirmedChildren(t *testing.T) {
	s := newTestSystrap(t)
	useEmptyPool(t)

	as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("NewAddressSpace failed: %v", err)
	}
	sp := as.(*subprocess)
	waitRequestGoroutineIdle(sp)
	sp.syscallThreadMu.Lock()
	numChildren := len(sp.childTIDs)
	sp.syscallThreadMu.Unlock()
	if numChildren == 0 {
		t.Skip("subprocess has no sysmsg threads")
	}

	// The children of the stub process are left as zombies of the test
	// process, so their exit cannot be confirmed.
	saved := reapsOrphans.Load()
	defer reapsOrphans.Store(saved)
	reapsOrphans.Store(false)
	leakedBefore := subprocessMemoryLeaked.Value()

	sp.Release()
	globalPool.destroyExpired(time.Now().Add(time.Hour), time.Minute, 0)

	for deadline := time.Now().Add(10 * time.Second); subprocessMemoryLeaked.Value() == leakedBefore; {
		if time.Now().After(deadline) {
			t.Fatalf("subprocess_memory_leaked was not incremented")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !isMapped(sp.threadContextRegion) {
		t.Errorf("thread context region was unmapped")
	}

	// Reap the zombies.
	sp.syscallThreadMu.Lock()
	defer sp.syscallThreadMu.Unlock()
	for _, tid := range sp.childTIDs {
		if _, err := unix.Wait4(int(tid), nil, unix.WALL, nil); err != nil {
			t.Errorf("failed to reap child %d: %v", tid, err)
		}
	}
}

func TestSubprocessPoolReuse(t *testing.T) {
	s := newTestSystrap(t)

	as1, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("NewAddressSpace failed: %v", err)
	}
	as1.Release()

	as2, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("NewAddressSpace failed: %v", err)
	}
	defer as2.Release()

	if as1.(*subprocess) != as2.(*subprocess) {
		t.Errorf("NewAddressSpace did not reuse the pooled subprocess")
	}
}

// BenchmarkAddressSpaceLifecycle creates and releases an address space per
// iteration. With "reused", the address space reuses a pooled subprocess.
// With "recreated", the pooled subprocess expires after each iteration, so
// each iteration creates, destroys and reaps a subprocess.
func BenchmarkAddressSpaceLifecycle(b *testing.B) {
	s := newTestSystrap(b)
	useEmptyPool(b)

	for _, bc := range []struct {
		name   string
		expire bool
	}{
		{name: "reused", expire: false},
		{name: "recreated", expire: true},
	} {
		b.Run(bc.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
				if err != nil {
					b.Fatalf("NewAddressSpace failed: %v", err)
				}
				as.Release()
				if bc.expire {
					for _, sp := range globalPool.removeExpired(time.Now().Add(time.Hour), time.Minute, 0) {
						sp.destroy()
						sp.reap(reapsOrphans.Load())
					}
				}
			}
		})
	}
}

func TestWaitExitPtraceStop(t *testing.T) {
	cmd, err := startStuckChild()
	if err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid

	// Only the tracer thread can interrupt the child.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SEIZE, uintptr(pid), 0, 0, 0, 0); errno != 0 {
		stopChild(cmd)
		t.Fatalf("PTRACE_SEIZE failed: %v", errno)
	}
	if _, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_INTERRUPT, uintptr(pid), 0, 0, 0, 0); errno != 0 {
		stopChild(cmd)
		t.Fatalf("PTRACE_INTERRUPT failed: %v", errno)
	}

	failedBefore := subprocessReapFailed.Value()
	if waitExit(int32(pid)) {
		t.Errorf("waitExit returned true for a process in a ptrace stop")
	}
	if got := subprocessReapFailed.Value() - failedBefore; got != 1 {
		t.Errorf("subprocess_reap_failed increased by %d, want 1", got)
	}
	if err := unix.Kill(pid, 0); err != nil {
		t.Errorf("process in a ptrace stop was reaped: %v", err)
	}

	if err := unix.Kill(pid, unix.SIGKILL); err != nil {
		t.Fatalf("kill failed: %v", err)
	}
	if !waitExit(int32(pid)) {
		t.Errorf("waitExit failed for a killed process")
	}
}

func TestWaitExitNotChild(t *testing.T) {
	for _, tid := range []int32{0, -1, int32(unix.Getpid())} {
		failedBefore := subprocessReapFailed.Value()
		if waitExit(tid) {
			t.Errorf("waitExit(%d) returned true", tid)
		}
		if got := subprocessReapFailed.Value() - failedBefore; got != 1 {
			t.Errorf("waitExit(%d): subprocess_reap_failed increased by %d, want 1", tid, got)
		}
	}
}

func TestSubprocessPoolExpireDeadStub(t *testing.T) {
	s := newTestSystrap(t)
	useEmptyPool(t)

	as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("NewAddressSpace failed: %v", err)
	}
	sp := as.(*subprocess)
	waitRequestGoroutineIdle(sp)
	sp.Release()

	// The stub process dies while the subprocess is in the pool.
	tid := sp.syscallThread.thread.tid
	sp.syscallThread.thread.kill()
	for deadline := time.Now().Add(10 * time.Second); ; {
		var info linux.SignalInfo
		_, _, errno := unix.Syscall6(unix.SYS_WAITID, unix.P_PID, uintptr(tid), uintptr(unsafe.Pointer(&info)), unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, 0, 0)
		if errno != 0 {
			t.Fatalf("waitid(%d) failed: %v", tid, errno)
		}
		if info.PID() != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stub process %d did not exit", tid)
		}
		time.Sleep(10 * time.Millisecond)
	}
	leakedBefore := subprocessMemoryLeaked.Value()

	region := sp.threadContextRegion
	globalPool.destroyExpired(time.Now().Add(time.Hour), time.Minute, 0)

	if !waitGone(tid) {
		t.Errorf("stub process %d was not reaped", tid)
	}
	if _, ok := <-sp.requests; ok {
		t.Errorf("unexpected request on a destroyed subprocess")
	}
	if !waitUnmapped(region) {
		t.Errorf("thread context region is still mapped")
	}
	waitChildrenGone(t, sp)
	if got := subprocessMemoryLeaked.Value(); got != leakedBefore {
		t.Errorf("subprocess_memory_leaked increased by %d", got-leakedBefore)
	}
}

// TestSubprocessDestroyAfterSwitch destroys a subprocess that ran application
// code, and then interrupts a stale context of it.
func TestSubprocessDestroyAfterSwitch(t *testing.T) {
	s := newTestSystrap(t)
	useEmptyPool(t)

	as, pctx, ac := newUserCodeContext(t, s)
	mm := &testMemoryManager{as: as}
	for i := 0; i < 100; i++ {
		if si, _, err := pctx.Switch(pkgcontext.Background(), mm, ac, 0); err != nil {
			t.Fatalf("Switch failed at iteration %d: %v (si: %v)", i, err, si)
		}
		ac.SetReturn(0)
	}
	sp := as.(*subprocess)
	waitRequestGoroutineIdle(sp)
	sc := pctx.sharedContext.Load()
	sp.sysmsgThreadsMu.RLock()
	var stacks []uintptr
	ranges := []memmap.FileRange{sp.contextQueueFR, sp.threadContextFR, sp.syscallThread.stackRange}
	for _, st := range sp.sysmsgThreads {
		stacks = append(stacks, sysmsg.MsgToStackAddr(uintptr(unsafe.Pointer(st.msg))))
		ranges = append(ranges, st.stackRange)
	}
	sp.sysmsgThreadsMu.RUnlock()
	if len(stacks) == 0 {
		t.Fatalf("subprocess has no sysmsg threads")
	}
	// A stack that a failed sysmsg thread setup kept out of use.
	outOfUse, err := s.memoryFile.Allocate(uint64(sysmsg.PerThreadSharedStackSize), pgalloc.AllocOpts{Kind: usage.System, Dir: pgalloc.TopDown})
	if err != nil {
		t.Fatalf("cannot allocate a sysmsg stack: %v", err)
	}
	sp.kickSysmsgMu.Lock()
	sp.numSysmsgStacksOutOfUse++
	sp.sysmsgStacksOutOfUse = append(sp.sysmsgStacksOutOfUse, outOfUse)
	sp.kickSysmsgMu.Unlock()
	ranges = append(ranges, outOfUse)
	// Hold a reference on each shared range, so that the test can check
	// that the subprocess drops its reference exactly once.
	for _, fr := range ranges {
		s.memoryFile.IncRef(fr, 0)
	}
	pctx.Release()
	as.Release()

	leakedBefore := subprocessMemoryLeaked.Value()
	failedBefore := subprocessReapFailed.Value()
	region := sp.threadContextRegion
	globalPool.destroyExpired(time.Now().Add(time.Hour), time.Minute, 0)

	if !waitUnmapped(region) {
		t.Fatalf("thread context region is still mapped")
	}
	for _, stack := range stacks {
		if isMapped(stack) {
			t.Errorf("sysmsg stack %#x is still mapped", stack)
		}
	}
	if got := subprocessMemoryLeaked.Value() - leakedBefore; got != 0 {
		t.Errorf("subprocess_memory_leaked increased by %d", got)
	}
	if got := subprocessReapFailed.Value() - failedBefore; got != 0 {
		t.Errorf("subprocess_reap_failed increased by %d", got)
	}
	// The reap goroutine releases the memory after it unmaps it.
	for _, fr := range ranges {
		for deadline := time.Now().Add(10 * time.Second); !s.memoryFile.HasUniqueRef(fr); {
			if time.Now().After(deadline) {
				t.Errorf("subprocess did not release its reference on %v", fr)
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		s.memoryFile.DecRef(fr)
	}

	// A stale context must not access the unmapped memory.
	sc.NotifyInterrupt()
}

// TestSubprocessDestroyConcurrentInterrupts interrupts stale contexts while
// their subprocesses are destroyed and their memory is released.
func TestSubprocessDestroyConcurrentInterrupts(t *testing.T) {
	s := newTestSystrap(t)
	useEmptyPool(t)

	for i := 0; i < 20; i++ {
		as, pctx, ac := newUserCodeContext(t, s)
		mm := &testMemoryManager{as: as}
		if si, _, err := pctx.Switch(pkgcontext.Background(), mm, ac, 0); err != nil {
			t.Fatalf("Switch failed: %v (si: %v)", err, si)
		}
		sp := as.(*subprocess)
		waitRequestGoroutineIdle(sp)
		requireSeccompNotify(t, sp)
		sc := pctx.sharedContext.Load()
		pctx.Release()
		as.Release()

		var stop atomic.Bool
		var wg sync.WaitGroup
		for j := 0; j < 4; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for !stop.Load() {
					sc.NotifyInterrupt()
				}
			}()
		}
		globalPool.destroyExpired(time.Now().Add(time.Hour), time.Minute, 0)
		// The FD is closed after reap passes the interrupt barrier, so
		// this also shows that an interrupt stream cannot starve the reap.
		waitSeccompNotifyClosed(t, sp)
		stop.Store(true)
		wg.Wait()
	}
}

func TestReleaseDeadSubprocessKeepsMemory(t *testing.T) {
	s := newTestSystrap(t)
	useEmptyPool(t)

	as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("NewAddressSpace failed: %v", err)
	}
	sp := as.(*subprocess)
	// Wait for the request goroutine to finish its last request. Killing
	// the stub while detach() waits for the first seccomp notification
	// makes detach panic.
	waitRequestGoroutineIdle(sp)
	requireSeccompNotify(t, sp)
	sp.kill()
	as.Release()
	waitSeccompNotifyClosed(t, sp)

	if got := poolLen(); got != 0 {
		t.Errorf("pool size = %d, want 0", got)
	}
	if _, ok := <-sp.requests; ok {
		t.Errorf("unexpected request on a dead subprocess")
	}
	if !isMapped(sp.threadContextRegion) {
		t.Errorf("thread context region of a dead subprocess was unmapped")
	}
}

func TestSubprocessReapWaitsForInterrupters(t *testing.T) {
	s := newTestSystrap(t)
	useEmptyPool(t)

	as, err := s.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		t.Fatalf("NewAddressSpace failed: %v", err)
	}
	sp := as.(*subprocess)
	waitRequestGoroutineIdle(sp)
	sp.Release()

	// Simulate an in-flight NotifyInterrupt call.
	sp.interruptMu.RLock()
	region := sp.threadContextRegion
	globalPool.destroyExpired(time.Now().Add(time.Hour), time.Minute, 0)

	// The stub process is not killed or reaped, and the memory is not
	// released.
	time.Sleep(100 * time.Millisecond)
	tid := sp.syscallThread.thread.tid
	if err := unix.Kill(int(tid), 0); err != nil {
		t.Errorf("stub process %d was reaped during an interrupt: %v", tid, err)
	}
	if !isMapped(region) {
		t.Errorf("thread context region was unmapped during an interrupt")
	}

	sp.interruptMu.RUnlock()
	if !waitGone(tid) {
		t.Errorf("stub process %d still exists", tid)
	}
	if !waitUnmapped(region) {
		t.Errorf("thread context region is still mapped")
	}
}

// TestReleaseDeadDoesNotCloseSeccompNotifyDuringRequest checks that the dead
// release path does not close, or write to, the seccomp notify FD while the
// request goroutine can still use it.
func TestReleaseDeadDoesNotCloseSeccompNotifyDuringRequest(t *testing.T) {
	// newSystrapTest initializes seccompNotifyIsSupported and provides a real
	// listener FD to duplicate and own.
	_, as, _, _ := newSystrapTest(t)
	if !seccompNotifyIsSupported {
		t.Skip("seccomp user notification is not supported")
	}
	owned := uintptr(as.(*subprocess).syscallThread.seccompNotify.Load())
	dup, err := unix.FcntlInt(owned, unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("cannot duplicate the listener: %v", err)
	}
	fd, err := ownSeccompNotifyFD(uintptr(dup))
	if err != nil {
		_ = unix.Close(dup)
		t.Fatalf("ownSeccompNotifyFD(%d) failed: %v", dup, err)
	}
	s := &subprocess{
		requests:          make(chan any),
		seccompNotifyDone: make(chan struct{}, 1),
		syscallThread: &syscallThread{
			seccompNotify: atomicbitops.FromInt32(fd),
			thread:        &thread{tid: int32(os.Getpid())},
		},
	}
	s.dead.Store(true)
	s.stubReaped.Store(true)

	// A request is in flight and holds syscallThreadMu.
	s.syscallThreadMu.Lock()
	done := make(chan struct{})
	go func() {
		s.releaseDead()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("releaseDead blocked on a request that holds syscallThreadMu")
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
		t.Errorf("seccomp notify FD was closed during a request: %v", err)
	}

	// The request goroutine finishes its last request and closes the FD
	// after it receives the signal.
	s.syscallThreadMu.Unlock()
	closed := make(chan struct{})
	go func() {
		<-s.seccompNotifyDone
		s.syscallThreadMu.Lock()
		s.closeSeccompNotifyLocked()
		s.syscallThreadMu.Unlock()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("seccomp notify FD was not closed after the signal")
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
		t.Errorf("seccomp notify FD is still open after the signal")
	}
	s.syscallThreadMu.Lock()
	notify := s.syscallThread.seccompNotify.Load()
	s.syscallThreadMu.Unlock()
	if notify != -1 {
		t.Errorf("seccompNotify field was not cleared: got %d, want -1", notify)
	}
}
