// Copyright 2018 The gVisor Authors.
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

package kernel

import (
	"math"
	"runtime"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/contexttest"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

const (
	// maxFD is the maximum FD to try to create in the map.
	//
	// This number of open files has been seen in the wild.
	maxFD = 2 * 1024
)

// testFD is a read-only FileDescriptionImpl representing a regular file.
type testFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// Release implements FileDescriptionImpl.Release.
func (fd *testFD) Release(context.Context) {}

func newTestFD(ctx context.Context, vfsObj *vfs.VirtualFilesystem) *vfs.FileDescription {
	vd := vfsObj.NewAnonVirtualDentry("testFD")
	defer vd.DecRef(ctx)
	var fd testFD
	fd.vfsfd.Init(&fd, 0 /* flags */, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{})
	return &fd.vfsfd
}

func runTest(t testing.TB, fn func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet)) {
	t.Helper() // Don't show in stacks.

	// Create the limits and context.
	limitSet := limits.NewLimitSet()
	limitSet.Set(limits.NumberOfFiles, limits.Limit{maxFD, maxFD}, true)
	ctx := contexttest.WithLimitSet(contexttest.Context(t), limitSet)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}

	fd := newTestFD(ctx, vfsObj)
	defer fd.DecRef(ctx)

	// Create the table.
	fdTable := new(FDTable)
	fdTable.k = &Kernel{}
	fdTable.k.MaxFDLimit.Store(MaxFdLimit)
	fdTable.init()

	// Run the test.
	fn(ctx, fdTable, fd, limitSet)
}

// TestFDTableMany allocates maxFD FDs, i.e. maxes out the FDTable, until there
// is no room, then makes sure that NewFDAt works and also that if we remove
// one and add one that works too.
func TestFDTableMany(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		for i := 0; i < maxFD; i++ {
			if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
				t.Fatalf("Allocated %v FDs but wanted to allocate %v", i, maxFD)
			}
		}

		if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err == nil {
			t.Fatalf("fdTable.NewFDs(0, r) in full map: got nil, wanted error")
		}

		df, err := fdTable.NewFDAt(ctx, 1, fd, FDFlags{})
		if err != nil {
			t.Fatalf("fdTable.NewFDAt(1, r, FDFlags{}): got %v, wanted nil", err)
		}
		if got, want := df, fd; got != want {
			t.Fatalf("fdTable.NewFDAt(1, r, FDFlags{}): got %v, want %v", got, want)
		}
		df.DecRef(ctx)

		i := int32(2)
		fdTable.Remove(ctx, i)
		if fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil || fds[0] != i {
			t.Fatalf("Allocated %v FDs but wanted to allocate %v: %v", i, maxFD, err)
		}
	})
}

func TestFDTableOverLimit(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		if _, err := fdTable.NewFDs(ctx, maxFD, []*vfs.FileDescription{fd}, FDFlags{}); err == nil {
			t.Fatalf("fdTable.NewFDs(maxFD, f): got nil, wanted error")
		}

		if _, err := fdTable.NewFDs(ctx, maxFD-2, []*vfs.FileDescription{fd, fd, fd}, FDFlags{}); err == nil {
			t.Fatalf("fdTable.NewFDs(maxFD-2, {f,f,f}): got nil, wanted error")
		}

		if fds, err := fdTable.NewFDs(ctx, maxFD-3, []*vfs.FileDescription{fd, fd, fd}, FDFlags{}); err != nil {
			t.Fatalf("fdTable.NewFDs(maxFD-3, {f,f,f}): got %v, wanted nil", err)
		} else {
			for _, fd := range fds {
				fdTable.Remove(ctx, fd)
			}
		}

		if fds, err := fdTable.NewFDs(ctx, maxFD-1, []*vfs.FileDescription{fd}, FDFlags{}); err != nil || fds[0] != maxFD-1 {
			t.Fatalf("fdTable.NewFDAt(1, r, FDFlags{}): got %v, wanted nil", err)
		}

		if fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
			t.Fatalf("Adding an FD to a resized map: got %v, want nil", err)
		} else if len(fds) != 1 || fds[0] != 0 {
			t.Fatalf("Added an FD to a resized map: got %v, want {1}", fds)
		}
	})
}

// TestFDTable does a set of simple tests to make sure simple adds, removes,
// GetRefs, and DecRefs work. The ordering is just weird enough that a
// table-driven approach seemed clumsy.
func TestFDTable(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		// Cap the limit at one.
		limitSet.Set(limits.NumberOfFiles, limits.Limit{1, maxFD}, true)

		if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
			t.Fatalf("Adding an FD to an empty 1-size map: got %v, want nil", err)
		}

		if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err == nil {
			t.Fatalf("Adding an FD to a filled 1-size map: got nil, wanted an error")
		}

		// Remove the previous limit.
		limitSet.Set(limits.NumberOfFiles, limits.Limit{maxFD, maxFD}, true)

		if fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
			t.Fatalf("Adding an FD to a resized map: got %v, want nil", err)
		} else if len(fds) != 1 || fds[0] != 1 {
			t.Fatalf("Added an FD to a resized map: got %v, want {1}", fds)
		}

		df, err := fdTable.NewFDAt(ctx, 1, fd, FDFlags{})
		if err != nil {
			t.Fatalf("Replacing FD 1 via fdTable.NewFDAt(1, r, FDFlags{}): got %v, wanted nil", err)
		}
		if got, want := df, fd; got != want {
			t.Fatalf("fdTable.NewFDAt(1, r, FDFlags{}): got %v, want %v", got, want)
		}
		df.DecRef(ctx)

		if _, err := fdTable.NewFDAt(ctx, maxFD+1, fd, FDFlags{}); err == nil {
			t.Fatalf("Using an FD that was too large via fdTable.NewFDAt(%v, r, FDFlags{}): got nil, wanted an error", maxFD+1)
		}

		if ref, _ := fdTable.Get(1); ref == nil {
			t.Fatalf("fdTable.Get(1): got nil, wanted %v", fd)
		}

		if ref, _ := fdTable.Get(2); ref != nil {
			t.Fatalf("fdTable.Get(2): got a %v, wanted nil", ref)
		}

		ref := fdTable.Remove(ctx, 1)
		if ref == nil {
			t.Fatalf("fdTable.Remove(1) for an existing FD: failed, want success")
		}
		ref.DecRef(ctx)

		if ref := fdTable.Remove(ctx, 1); ref != nil {
			t.Fatalf("r.Remove(1) for a removed FD: got success, want failure")
		}
	})
}

func TestFDTableRemoveDoesNotGrow(t *testing.T) {
	for _, test := range []struct {
		name     string
		openFD   int32 // -1 leaves the table empty.
		removeFD int32
	}{
		{"empty", -1, 0},
		{"empty_large_fd", -1, math.MaxInt32},
		{"missing_bucket", fdsPerBucket, 0},
		{"missing_entry", fdsPerBucket, fdsPerBucket + 1},
		{"past_table", fdsPerBucket, 2 * fdsPerBucket},
		{"large_fd", fdsPerBucket, math.MaxInt32},
	} {
		t.Run(test.name, func(t *testing.T) {
			runTest(t, func(ctx context.Context, fdTable *FDTable, file *vfs.FileDescription, _ *limits.LimitSet) {
				defer fdTable.DecRef(ctx)
				if test.openFD >= 0 {
					if _, err := fdTable.NewFDAt(ctx, test.openFD, file, FDFlags{}); err != nil {
						t.Fatalf("NewFDAt(%d): %v", test.openFD, err)
					}
				}

				maxFDs := fdTable.CurrentMaxFDs()
				// get reports whether the entry is backed by an allocated bucket.
				_, _, hadBucket := fdTable.get(test.removeFD)
				if removed := fdTable.Remove(ctx, test.removeFD); removed != nil {
					removed.DecRef(ctx)
					t.Fatalf("Remove(%d) returned a file for an absent FD", test.removeFD)
				}
				if got := fdTable.CurrentMaxFDs(); got != maxFDs {
					t.Errorf("Remove(%d) grew table capacity from %d to %d", test.removeFD, maxFDs, got)
				}
				if _, _, hasBucket := fdTable.get(test.removeFD); hasBucket != hadBucket {
					t.Errorf("Remove(%d) allocated a bucket", test.removeFD)
				}
				if test.openFD >= 0 && !fdTable.Exists(test.openFD) {
					t.Errorf("Remove(%d) removed unrelated FD %d", test.removeFD, test.openFD)
				}
			})
		})
	}
}

func TestFDReservationInvisible(t *testing.T) {
	runTest(t, func(ctx context.Context, table *FDTable, file *vfs.FileDescription, _ *limits.LimitSet) {
		r, err := table.ReserveFD(ctx, 0)
		if err != nil {
			t.Fatalf("ReserveFD: %v", err)
		}
		defer r.Release(ctx)
		if got, _ := table.Get(r.fd); got != nil {
			got.DecRef(ctx)
			t.Fatal("reservation exposed a file")
		}
		if table.Exists(r.fd) || len(table.GetFDs(ctx)) != 0 {
			t.Fatal("reservation exposed through descriptor enumeration")
		}
		clone := table.Fork(ctx, MaxFdLimit)
		if fd, err := clone.NewFD(ctx, 0, file, FDFlags{}); err != nil || fd != r.fd {
			t.Fatalf("reservation inherited by fork: fd=%d, err=%v", fd, err)
		}
		clone.DecRef(ctx)
		if displaced, err := table.NewFDAt(ctx, r.fd, file, FDFlags{}); !linuxerr.Equals(linuxerr.EBUSY, err) || displaced != nil {
			t.Fatalf("NewFDAt on reservation: displaced=%v, err=%v", displaced, err)
		}
		if got := table.Remove(ctx, r.fd); got != nil {
			got.DecRef(ctx)
			t.Fatal("close removed reservation")
		}
		table.SetFlagsForRange(ctx, r.fd, r.fd, FDFlags{CloseOnExec: true})
		fd, err := table.NewFD(ctx, 0, file, FDFlags{})
		if err != nil || fd == r.fd {
			t.Fatalf("NewFD reused reservation: fd=%d, err=%v", fd, err)
		}
		removedFD, removed := table.RemoveNextInRange(ctx, 0, MaxFdLimit)
		if removedFD != fd || removed == nil {
			t.Fatalf("close_range failed to skip reservation: fd=%d, file=%v", removedFD, removed)
		}
		removed.DecRef(ctx)
		if got := r.Install(ctx, file, FDFlags{}); got != r.fd {
			t.Fatalf("Install: got %d, want %d", got, r.fd)
		}
		r.Release(ctx)
		installed, flags := table.Get(r.fd)
		if installed != file || !flags.CloseOnExec {
			t.Fatalf("installed file=%v, flags=%v", installed, flags)
		}
		installed.DecRef(ctx)
		table.Remove(ctx, r.fd).DecRef(ctx)
	})
}

// Flags set on a reserved FD by SetFlagsForRange survive close, are merged
// with the installer's flags, and are discarded when the reservation is
// released, matching Linux's close_on_exec bitmap semantics.
func TestFDReservationFlags(t *testing.T) {
	runTest(t, func(ctx context.Context, table *FDTable, file *vfs.FileDescription, _ *limits.LimitSet) {
		r, err := table.ReserveFD(ctx, 0)
		if err != nil {
			t.Fatalf("ReserveFD: %v", err)
		}
		if err := table.SetFlags(ctx, r.fd, FDFlags{CloseOnExec: true}); !linuxerr.Equals(linuxerr.EBADF, err) {
			t.Fatalf("SetFlags on reservation: got %v, want EBADF", err)
		}
		table.SetFlagsForRange(ctx, r.fd, r.fd, FDFlags{CloseOnExec: true})
		// close() on a reserved FD does not clear its flags.
		if got := table.Remove(ctx, r.fd); got != nil {
			got.DecRef(ctx)
			t.Fatal("close removed reservation")
		}
		if got := r.Install(ctx, file, FDFlags{}); got != r.fd {
			t.Fatalf("Install: got %d, want %d", got, r.fd)
		}
		installed, flags := table.Get(r.fd)
		if installed != file || !flags.CloseOnExec {
			t.Fatalf("installed file=%v, flags=%v, want CloseOnExec", installed, flags)
		}
		installed.DecRef(ctx)
		table.Remove(ctx, r.fd).DecRef(ctx)

		// A released reservation does not leak flags to the next allocation.
		r2, err := table.ReserveFD(ctx, 0)
		if err != nil {
			t.Fatalf("ReserveFD: %v", err)
		}
		table.SetFlagsForRange(ctx, r2.fd, r2.fd, FDFlags{CloseOnExec: true})
		r2.Release(ctx)
		fd, err := table.NewFD(ctx, 0, file, FDFlags{})
		if err != nil || fd != r2.fd {
			t.Fatalf("released slot not reused: fd=%d, err=%v", fd, err)
		}
		reused, flags := table.Get(fd)
		if reused != file || flags.CloseOnExec {
			t.Fatalf("reused file=%v, flags=%v, want no CloseOnExec", reused, flags)
		}
		reused.DecRef(ctx)
		table.Remove(ctx, fd).DecRef(ctx)
	})
}

func TestFDReservationRelease(t *testing.T) {
	runTest(t, func(ctx context.Context, table *FDTable, file *vfs.FileDescription, limitSet *limits.LimitSet) {
		limitSet.Set(limits.NumberOfFiles, limits.Limit{Cur: 1, Max: 1}, true)
		r, err := table.ReserveFD(ctx, 0)
		if err != nil {
			t.Fatalf("ReserveFD: %v", err)
		}
		defer r.Release(ctx)
		if _, err := table.NewFD(ctx, 0, file, FDFlags{}); !linuxerr.Equals(linuxerr.EMFILE, err) {
			t.Fatalf("NewFD at reserved limit: got %v, want EMFILE", err)
		}
		if _, err := table.ReserveFD(ctx, 0); !linuxerr.Equals(linuxerr.EMFILE, err) {
			t.Fatalf("ReserveFD at reserved limit: got %v, want EMFILE", err)
		}
		r.Release(ctx)
		r.Release(ctx)
		fd, err := table.NewFD(ctx, 0, file, FDFlags{})
		if err != nil || fd != 0 {
			t.Fatalf("released slot not reusable: fd=%d, err=%v", fd, err)
		}
		table.Remove(ctx, fd).DecRef(ctx)
	})
}

func TestFDReservationConcurrent(t *testing.T) {
	runTest(t, func(ctx context.Context, table *FDTable, file *vfs.FileDescription, _ *limits.LimitSet) {
		const count = 32
		reservations := make(chan *FDReservation, count)
		var wg sync.WaitGroup
		for i := 0; i < count; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := table.ReserveFD(ctx, 0)
				if err != nil {
					t.Errorf("ReserveFD: %v", err)
					return
				}
				reservations <- r
			}()
		}
		wg.Wait()
		close(reservations)
		seen := make(map[int32]bool)
		for r := range reservations {
			if seen[r.fd] {
				t.Errorf("duplicate reservation: %d", r.fd)
			}
			seen[r.fd] = true
			r.Release(ctx)
		}
		if len(seen) != count {
			t.Errorf("reserved %d FDs, want %d", len(seen), count)
		}
		fd, err := table.NewFD(ctx, 0, file, FDFlags{})
		if err != nil || fd != 0 {
			t.Fatalf("concurrent reservations leaked: fd=%d, err=%v", fd, err)
		}
		table.Remove(ctx, fd).DecRef(ctx)
	})
}

func TestDescriptorFlags(t *testing.T) {
	runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		if df, err := fdTable.NewFDAt(ctx, 2, fd, FDFlags{CloseOnExec: true}); err != nil {
			t.Fatalf("fdTable.NewFDAt(2, r, FDFlags{}): got %v, wanted nil", err)
		} else if df != nil {
			t.Fatalf("fdTable.NewFDAt(2, r, FDFlags{}) displaced FD")
		}

		newFile, flags := fdTable.Get(2)
		if newFile == nil {
			t.Fatalf("fdTable.Get(2): got a %v, wanted nil", newFile)
		}

		if !flags.CloseOnExec {
			t.Fatalf("new File flags %v don't match original %d\n", flags, 0)
		}
	})
}

func BenchmarkFDLookupAndDecRef(b *testing.B) {
	b.StopTimer() // Setup.

	runTest(b, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd, fd, fd, fd, fd}, FDFlags{})
		if err != nil {
			b.Fatalf("fdTable.NewFDs: got %v, wanted nil", err)
		}

		b.StartTimer() // Benchmark.
		for i := 0; i < b.N; i++ {
			tf, _ := fdTable.Get(fds[i%len(fds)])
			tf.DecRef(ctx)
		}
	})
}

func BenchmarkNewFDAt(b *testing.B) {
	const maxLimit = 1 << 31
	b.StopTimer() // Setup.

	runTest(b, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		// Remove the previous limit.
		limitSet.Set(limits.NumberOfFiles, limits.Limit{maxLimit, maxLimit}, true)

		b.StartTimer() // Benchmark.
		for i := 0; i < b.N; i++ {
			_, err := fdTable.NewFDAt(ctx, int32(i%maxLimit), fd, FDFlags{})
			if err != nil {
				b.Fatalf("fdTable.NewFDAt: got %v, wanted nil", err)
			}
		}
	})
}

func BenchmarkFork(b *testing.B) {
	b.StopTimer() // Setup.

	runTest(b, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		for i := 0; i < maxFD; i++ {
			_, err := fdTable.NewFDAt(ctx, int32(i), fd, FDFlags{})
			if err != nil {
				b.Fatalf("fdTable.NewFDs: got %v, wanted nil", err)
			}
		}

		b.StartTimer() // Benchmark.
		for i := 0; i < b.N; i++ {
			t := fdTable.Fork(ctx, maxFD)
			t.DecRef(ctx)
		}
	})
}

func BenchmarkCreateWithMaxFD(b *testing.B) {
	const maxLimit = 1 << 31
	runTest(b, func(ctx context.Context, _ *FDTable, fd *vfs.FileDescription, limitSet *limits.LimitSet) {
		// Remove the previous limit.
		limitSet.Set(limits.NumberOfFiles, limits.Limit{maxLimit, maxLimit}, true)

		for i := 0; i < b.N; i++ {
			fdTable := new(FDTable)
			fdTable.init()
			_, err := fdTable.NewFDAt(ctx, maxLimit-1, fd, FDFlags{})
			if err != nil {
				b.Fatalf("fdTable.NewFDs: got %v, wanted nil", err)
			}
			fdTable.DecRef(ctx)
		}
	})
}

func BenchmarkFDLookupAndDecRefConcurrent(b *testing.B) {
	b.StopTimer() // Setup.

	runTest(b, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
		fds, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd, fd, fd, fd, fd}, FDFlags{})
		if err != nil {
			b.Fatalf("fdTable.NewFDs: got %v, wanted nil", err)
		}

		concurrency := runtime.GOMAXPROCS(0)
		if concurrency < 4 {
			concurrency = 4
		}
		each := b.N / concurrency

		b.StartTimer() // Benchmark.
		var wg sync.WaitGroup
		for i := 0; i < concurrency; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < each; i++ {
					tf, _ := fdTable.Get(fds[i%len(fds)])
					tf.DecRef(ctx)
				}
			}()
		}
		wg.Wait()
	})
}

func TestSetFlagsForRange(t *testing.T) {
	type testCase struct {
		name    string
		startFd int32
		endFd   int32
		wantErr bool
	}
	testCases := []testCase{
		{"negative ranges", -100, -10, true},
		{"inverted positive ranges", 100, 10, true},
		{"good range", maxFD / 4, maxFD / 2, false},
	}

	for _, test := range testCases {
		runTest(t, func(ctx context.Context, fdTable *FDTable, fd *vfs.FileDescription, _ *limits.LimitSet) {
			for i := 0; i < maxFD; i++ {
				if _, err := fdTable.NewFDs(ctx, 0, []*vfs.FileDescription{fd}, FDFlags{}); err != nil {
					t.Fatalf("testCase: %v\nfdTable.NewFDs(_, 0, %+v, FDFlags{}): %d, want: nil", test, []*vfs.FileDescription{fd}, err)
				}
			}

			newFlags := FDFlags{CloseOnExec: true}
			if err := fdTable.SetFlagsForRange(ctx, test.startFd, test.endFd, newFlags); (err == nil) == test.wantErr {
				t.Fatalf("testCase: %v\nfdTable.SetFlagsForRange(_, %d, %d, %v): %v, waf: %t", test, test.startFd, test.endFd, newFlags, err, test.wantErr)
			}

			if test.wantErr {
				return
			}

			testRangeFlags := func(start int32, end int32, expected FDFlags) {
				for i := start; i <= end; i++ {
					file, flags := fdTable.Get(i)
					if file == nil || flags != expected {
						t.Fatalf("testCase: %v\nfdTable.Get(%d): (%v, %v), wanted (non-nil, %v)", test, i, file, flags, expected)
					}
				}
			}
			testRangeFlags(0, test.startFd-1, FDFlags{})
			testRangeFlags(test.startFd, test.endFd, newFlags)
			testRangeFlags(test.endFd+1, maxFD-1, FDFlags{})
		})
	}
}
