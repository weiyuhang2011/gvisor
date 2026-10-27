// Copyright 2024 The gVisor Authors.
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

package hostmm

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const sampleMaps = `00400000-012f3000 r-xp 00000000 fd:01 1234 /usr/bin/runsc
012f3000-016e6000 r--p 00ef3000 fd:01 1234 /usr/bin/runsc
016e6000-01750000 rw-p 012e6000 fd:01 1234 /usr/bin/runsc
7f0000200000-7f0000300000 r-xp 00000000 fd:02 5678 /lib/libc.so.6
`

func TestParseMlockRegions(t *testing.T) {
	regions := parseMlockRegions(sampleMaps, "/usr/bin/runsc")
	if len(regions) != 2 {
		t.Fatalf("got %d regions, want 2", len(regions))
	}
	if regions[0].start != 0x400000 || regions[0].end != 0x12f3000 || regions[0].perms != "r-xp" {
		t.Errorf("region[0] = {%x, %x, %s}, want {400000, 12f3000, r-xp}", regions[0].start, regions[0].end, regions[0].perms)
	}
	if regions[1].start != 0x12f3000 || regions[1].end != 0x16e6000 || regions[1].perms != "r--p" {
		t.Errorf("region[1] = {%x, %x, %s}, want {12f3000, 16e6000, r--p}", regions[1].start, regions[1].end, regions[1].perms)
	}
}

func TestParseMlockRegionsDeletedSuffix(t *testing.T) {
	maps := `00400000-00500000 r-xp 00000000 fd:01 1234 /usr/bin/runsc (deleted)
00500000-00600000 r--p 00100000 fd:01 1234 /usr/bin/runsc (deleted)
00600000-00700000 rw-p 00200000 fd:01 1234 /usr/bin/runsc (deleted)
`
	// Both exePath with and without (deleted) should match after trimming.
	regions := parseMlockRegions(maps, "/usr/bin/runsc")
	if len(regions) != 2 {
		t.Fatalf("got %d regions, want 2", len(regions))
	}
}

func TestParseMlockRegionsExePathDeletedSuffix(t *testing.T) {
	maps := `00400000-00500000 r-xp 00000000 fd:01 1234 /usr/bin/runsc (deleted)
00500000-00600000 r--p 00100000 fd:01 1234 /usr/bin/runsc (deleted)
`
	// When the binary is deleted, readlink("/proc/self/exe") also returns
	// the " (deleted)" suffix. parseMlockRegions must still match.
	regions := parseMlockRegions(maps, "/usr/bin/runsc (deleted)")
	if len(regions) != 2 {
		t.Fatalf("got %d regions, want 2 (exePath with deleted suffix should still match)", len(regions))
	}
}

// TestMlockLimited checks that only RLIMIT_MEMLOCK and missing CAP_IPC_LOCK
// errors are treated as expected.
func TestMlockLimited(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{unix.ENOMEM, true},
		{unix.EPERM, true},
		{fmt.Errorf("wrapped: %w", unix.ENOMEM), true},
		{unix.EINVAL, false},
		{unix.EAGAIN, false},
	} {
		if got := mlockLimited(tc.err); got != tc.want {
			t.Errorf("mlockLimited(%v) = %t, want %t", tc.err, got, tc.want)
		}
	}
}

func TestMlockSentryText(t *testing.T) {
	// Ensure RLIMIT_MEMLOCK is large enough for the test binary's
	// text+rodata. In restricted environments (e.g. Bazel sandbox),
	// the default limit may be too low for mlock to succeed.
	var rlim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &rlim); err == nil && rlim.Cur < 128*1024*1024 {
		rlim.Cur = 128 * 1024 * 1024
		if rlim.Max < rlim.Cur {
			rlim.Max = rlim.Cur
		}
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &rlim); err != nil {
			t.Skipf("cannot raise RLIMIT_MEMLOCK (cur=%d): %v", rlim.Cur, err)
		}
	}

	if err := MlockSentryText(); err != nil {
		t.Fatalf("MlockSentryText() = %v", err)
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("reading /proc/self/status: %v", err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmLck:") {
			var kb int
			fmt.Sscanf(line, "VmLck: %d kB", &kb)
			if kb == 0 {
				t.Error("VmLck is 0 after MlockSentryText(), expected > 0")
			}
			t.Logf("VmLck: %d kB", kb)
			return
		}
	}
	t.Fatal("VmLck not found in /proc/self/status")
}
