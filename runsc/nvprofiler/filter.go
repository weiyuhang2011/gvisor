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
	"os"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// rules returns the syscalls that runsc-nvprofiler may make: those of the Go
// runtime, receiving requests and sending replies on conn, and the two
// driver ioctls. runsc-nvprofiler opens no files and creates no sockets.
func rules(conn int) seccomp.SyscallRules {
	r := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_CLOCK_GETTIME: seccomp.MatchAll{},
		unix.SYS_CLOSE:         seccomp.MatchAll{},
		unix.SYS_EPOLL_CREATE1: seccomp.MatchAll{},
		unix.SYS_EPOLL_CTL:     seccomp.MatchAll{},
		unix.SYS_EPOLL_PWAIT: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
		unix.SYS_EVENTFD2: seccomp.PerArg{
			seccomp.EqualTo(0),
		},
		unix.SYS_EXIT:       seccomp.MatchAll{},
		unix.SYS_EXIT_GROUP: seccomp.MatchAll{},
		unix.SYS_FCNTL: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.F_GETFL),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.F_SETFL),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.F_GETFD),
			},
		},
		// isControlFile checks the type of received files.
		unix.SYS_FSTAT: seccomp.MatchAll{},
		unix.SYS_FUTEX: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(linux.FUTEX_WAIT | linux.FUTEX_PRIVATE_FLAG),
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG),
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(0),
			},
		},
		unix.SYS_GETCPU: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
			seccomp.EqualTo(0),
		},
		unix.SYS_GETPID:       seccomp.MatchAll{},
		unix.SYS_GETRANDOM:    seccomp.MatchAll{},
		unix.SYS_GETTID:       seccomp.MatchAll{},
		unix.SYS_GETTIMEOFDAY: seccomp.MatchAll{},
		unix.SYS_IOCTL: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(rmAllocCmd),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(rmControlCmd),
			},
		},
		unix.SYS_MADVISE: seccomp.MatchAll{},
		unix.SYS_MMAP: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.MAP_PRIVATE | unix.MAP_ANONYMOUS | unix.MAP_FIXED),
			},
			seccomp.PerArg{ // Used by vdso getrandom().
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(unix.PROT_WRITE | unix.PROT_READ),
				seccomp.EqualTo(linux.MAP_DROPPABLE | unix.MAP_ANONYMOUS),
			},
		},
		unix.SYS_MPROTECT:  seccomp.MatchAll{},
		unix.SYS_MUNMAP:    seccomp.MatchAll{},
		unix.SYS_NANOSLEEP: seccomp.MatchAll{},
		unix.SYS_PPOLL:     seccomp.MatchAll{},
		unix.SYS_PRCTL: seccomp.PerArg{
			seccomp.EqualTo(unix.PR_SET_VMA),
			seccomp.EqualTo(unix.PR_SET_VMA_ANON_NAME),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		// Used by Go's automatic GOMAXPROCS updater to read cgroup CPU limits.
		unix.SYS_PREAD64: seccomp.MatchAll{},
		unix.SYS_READ:    seccomp.MatchAll{},
		unix.SYS_RECVMSG: seccomp.PerArg{
			seccomp.EqualTo(uintptr(conn)),
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MSG_CMSG_CLOEXEC),
		},
		unix.SYS_RESTART_SYSCALL: seccomp.MatchAll{},
		// May be used by the runtime during panic().
		unix.SYS_RT_SIGACTION:   seccomp.MatchAll{},
		unix.SYS_RT_SIGPROCMASK: seccomp.MatchAll{},
		unix.SYS_RT_SIGRETURN:   seccomp.MatchAll{},
		// Used by Go's automatic GOMAXPROCS updater.
		unix.SYS_SCHED_GETAFFINITY: seccomp.PerArg{
			seccomp.EqualTo(0),
		},
		unix.SYS_SCHED_YIELD: seccomp.MatchAll{},
		unix.SYS_SENDMSG: seccomp.PerArg{
			seccomp.EqualTo(uintptr(conn)),
			seccomp.AnyValue{},
			seccomp.EqualTo(unix.MSG_NOSIGNAL),
		},
		unix.SYS_SIGALTSTACK: seccomp.MatchAll{},
		unix.SYS_TGKILL: seccomp.PerArg{
			seccomp.EqualTo(uintptr(os.Getpid())),
		},
		unix.SYS_WRITE: seccomp.MatchAll{},
	})
	return r.Set(unix.SYS_CLONE, cloneRule)
}
