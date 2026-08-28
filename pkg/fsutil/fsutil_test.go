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

package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// forEachOpenPath runs fn with openat2(2) if the host has it, and with the
// openat(2) fallback.
func forEachOpenPath(t *testing.T, fn func(t *testing.T)) {
	saved := openat2Unsupported.Load()
	defer openat2Unsupported.Store(saved)
	if !saved {
		t.Run("openat2", fn)
	}
	openat2Unsupported.Store(true)
	t.Run("fallback", fn)
}

// openFDCount returns the number of FDs open in this process.
func openFDCount(t *testing.T) int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func createHow() *unix.OpenHow {
	return &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    0644,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	}
}

func TestOpenNoSymlinks(t *testing.T) {
	forEachOpenPath(t, func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "a"), filepath.Join(dir, "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, "a", "dangling")); err != nil {
			t.Fatal(err)
		}

		t.Run("absolute path is created", func(t *testing.T) {
			fd, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "a", "b", "f"), createHow())
			if err != nil {
				t.Fatalf("OpenNoSymlinks() failed: %v", err)
			}
			unix.Close(fd)
		})

		t.Run("relative path is created", func(t *testing.T) {
			dirFD, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(dirFD)
			fd, err := OpenNoSymlinks(dirFD, "a/./b/g", createHow())
			if err != nil {
				t.Fatalf("OpenNoSymlinks() failed: %v", err)
			}
			unix.Close(fd)
			if _, err := os.Lstat(filepath.Join(dir, "a", "b", "g")); err != nil {
				t.Errorf("os.Lstat() failed: %v", err)
			}
		})

		t.Run("parent symlink is rejected", func(t *testing.T) {
			_, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "link", "b", "h"), createHow())
			if !errors.Is(err, unix.ELOOP) {
				t.Errorf("OpenNoSymlinks() err = %v, want %v", err, unix.ELOOP)
			}
			if _, err := os.Lstat(filepath.Join(dir, "a", "b", "h")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("os.Lstat() err = %v, want %v", err, os.ErrNotExist)
			}
		})

		t.Run("final symlink is not followed", func(t *testing.T) {
			_, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "a", "dangling"), createHow())
			if !errors.Is(err, unix.EEXIST) {
				t.Errorf("OpenNoSymlinks(O_CREAT|O_EXCL) err = %v, want %v", err, unix.EEXIST)
			}
			if _, err := os.Lstat(filepath.Join(dir, "target")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("os.Lstat() err = %v, want %v", err, os.ErrNotExist)
			}
			how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
			if _, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "link"), how); !errors.Is(err, unix.ELOOP) {
				t.Errorf("OpenNoSymlinks(O_RDONLY) err = %v, want %v", err, unix.ELOOP)
			}
		})

		t.Run("trailing slash", func(t *testing.T) {
			how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
			if _, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "link")+"/", how); !errors.Is(err, unix.ELOOP) {
				t.Errorf("OpenNoSymlinks(link/) err = %v, want %v", err, unix.ELOOP)
			}
			fd, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "a")+"//", how)
			if err != nil {
				t.Fatalf("OpenNoSymlinks(a//) failed: %v", err)
			}
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
				t.Errorf("Fstat(a//) = %+v, %v, want a directory", st, err)
			}
			unix.Close(fd)
			if _, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "a", "b", "f")+"/", how); !errors.Is(err, unix.ENOTDIR) {
				t.Errorf("OpenNoSymlinks(file/) err = %v, want %v", err, unix.ENOTDIR)
			}
			if _, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "new")+"/", createHow()); !errors.Is(err, unix.EISDIR) {
				t.Errorf("OpenNoSymlinks(new/, O_CREAT) err = %v, want %v", err, unix.EISDIR)
			}
		})

		t.Run("relative path with invalid dirFD", func(t *testing.T) {
			how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
			if _, err := OpenNoSymlinks(-1, "a/b", how); !errors.Is(err, unix.EBADF) {
				t.Errorf("OpenNoSymlinks(-1, a/b) err = %v, want %v", err, unix.EBADF)
			}
		})

		t.Run("absolute path leaks no FD", func(t *testing.T) {
			// Pass the number of a closed FD as dirFD, which the walk may then
			// get for an FD that it opens.
			free, err := unix.Open(dir, unix.O_PATH|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			unix.Close(free)
			before := openFDCount(t)
			how := &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS}
			fd, err := OpenNoSymlinks(free, filepath.Join(dir, "a", "b"), how)
			if err != nil {
				t.Fatalf("OpenNoSymlinks() failed: %v", err)
			}
			unix.Close(fd)
			if after := openFDCount(t); after != before {
				t.Errorf("open FDs = %d after OpenNoSymlinks, want %d", after, before)
			}
		})

		t.Run("other resolve flags are rejected", func(t *testing.T) {
			how := createHow()
			how.Resolve |= unix.RESOLVE_BENEATH
			if _, err := OpenNoSymlinks(unix.AT_FDCWD, filepath.Join(dir, "x"), how); !errors.Is(err, unix.EINVAL) {
				t.Errorf("OpenNoSymlinks() err = %v, want %v", err, unix.EINVAL)
			}
		})
	})
}
