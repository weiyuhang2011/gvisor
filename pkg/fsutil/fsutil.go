// Copyright 2022 The gVisor Authors.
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

// Package fsutil contains filesystem utilities that can be shared between the
// sentry and other sandbox components.
package fsutil

import (
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// SelfFilestorePrefix is the prefix of the self filestore file name.
const SelfFilestorePrefix = ".gvisor.filestore."

// openat2Unsupported caches the fact that the host does not implement
// openat2(2), so that we don't pay for a failing syscall on every call.
var openat2Unsupported atomic.Bool

// Openat2 calls openat2(2), falling back to openat(2) on hosts that do not
// implement it (Linux < 5.6).
//
// The fallback cannot honor how.Resolve, so RESOLVE_* flags must only be used
// as defense-in-depth hardening, never as the sole protection against a
// malicious path.
func Openat2(dirFD int, path string, how *unix.OpenHow) (int, error) {
	if !openat2Unsupported.Load() {
		fd, err := unix.Openat2(dirFD, path, how)
		if err != unix.ENOSYS {
			return fd, err
		}
		openat2Unsupported.Store(true)
	}
	return unix.Openat(dirFD, path, int(how.Flags), uint32(how.Mode))
}

// OpenNoSymlinks is like Openat2 with how.Resolve set to RESOLVE_NO_SYMLINKS,
// but the fallback still refuses symlinks: it opens each parent component with
// O_NOFOLLOW and fails with ELOOP at a symlink, so the refusal holds on hosts
// without openat2(2). how.Resolve must be 0 or RESOLVE_NO_SYMLINKS.
func OpenNoSymlinks(dirFD int, path string, how *unix.OpenHow) (int, error) {
	if how.Resolve&^unix.RESOLVE_NO_SYMLINKS != 0 {
		return -1, unix.EINVAL
	}
	if !openat2Unsupported.Load() {
		h := *how
		h.Resolve = unix.RESOLVE_NO_SYMLINKS
		fd, err := unix.Openat2(dirFD, path, &h)
		if err != unix.ENOSYS {
			return fd, err
		}
		openat2Unsupported.Store(true)
	}

	flags := int(how.Flags) | unix.O_NOFOLLOW
	trimmed := strings.TrimRight(path, "/")
	if trimmed == "" {
		// path is empty or names the root directory, which is not a symlink.
		return unix.Openat(dirFD, path, flags, uint32(how.Mode))
	}
	// Every component before the last is walked below, and the last is
	// opened by the final openat(2).
	i := strings.LastIndexByte(trimmed, '/')
	walk, base := strings.Split(trimmed[:i+1], "/"), trimmed[i+1:]
	if len(trimmed) != len(path) {
		// A trailing slash makes path resolution follow a final symlink, so
		// walk the last component as a directory and open it as ".".
		if flags&unix.O_CREAT != 0 {
			return -1, unix.EISDIR
		}
		walk = append(walk, base)
		base = "."
	}
	// Track whether cur must be closed instead of comparing it with dirFD: an
	// absolute path ignores dirFD, which need not be open, so an FD opened
	// here may get the same number.
	cur, owned := dirFD, false
	defer func() {
		if owned {
			unix.Close(cur)
		}
	}()
	if trimmed[0] == '/' {
		fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		cur, owned = fd, true
	}
	for _, name := range walk {
		if name == "" || name == "." {
			continue
		}
		next, err := unix.Openat(cur, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == unix.ENOTDIR {
			// O_NOFOLLOW|O_DIRECTORY reports a symlink as ENOTDIR;
			// RESOLVE_NO_SYMLINKS reports it as ELOOP.
			var st unix.Stat_t
			if unix.Fstatat(cur, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				err = unix.ELOOP
			}
		}
		if err != nil {
			return -1, err
		}
		if owned {
			unix.Close(cur)
		}
		cur, owned = next, true
	}
	return unix.Openat(cur, base, flags, uint32(how.Mode))
}

// DirentHandler is a function that handles a dirent.
type DirentHandler func(ino uint64, off int64, ftype uint8, name string, reclen uint16)

// ForEachDirent retrieves all dirents from dirfd using getdents64(2) and
// invokes handleDirent on them.
func ForEachDirent(dirfd int, handleDirent DirentHandler) error {
	if _, err := unix.Seek(dirfd, unix.SEEK_SET, 0); err != nil {
		return err
	}
	var direntsBuf [8192]byte
	for {
		n, err := unix.Getdents(dirfd, direntsBuf[:])
		if err != nil {
			return err
		}
		if n <= 0 {
			return nil
		}
		ParseDirents(direntsBuf[:n], handleDirent)
	}
}

// DirentNames retrieves all dirents from dirfd using getdents64(2) and returns
// all the recorded dirent names.
func DirentNames(dirfd int) ([]string, error) {
	var names []string
	err := ForEachDirent(dirfd, func(_ uint64, _ int64, _ uint8, name string, _ uint16) {
		names = append(names, name)
	})
	return names, err
}

// RenameAt is a convenience wrapper to make the renameat syscall.
//
// RenameAt is equivalent to RenameAt2 with a zero flags argument.
func RenameAt(oldDirFD int, oldName string, newDirFD int, newName string) error {
	return RenameAt2(oldDirFD, oldName, newDirFD, newName, 0)
}
