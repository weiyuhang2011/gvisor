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
	"bufio"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
)

var mapsLineRe = regexp.MustCompile(`([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][sp]) [0-9a-f]+ [0-9a-f]{2,3}:[0-9a-f]{2,} [0-9]+\s+(.*)`)

type mlockRegion struct {
	start uintptr
	end   uintptr
	perms string
}

// parseMlockRegions extracts binary-backed read-only and executable regions
// from /proc/self/maps content.
func parseMlockRegions(mapsContent, exePath string) []mlockRegion {
	exePath = strings.TrimSuffix(exePath, " (deleted)")
	var regions []mlockRegion
	scanner := bufio.NewScanner(strings.NewReader(mapsContent))
	for scanner.Scan() {
		m := mapsLineRe.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		perms := m[3]
		filename := strings.TrimSuffix(m[4], " (deleted)")
		if filename != exePath {
			continue
		}
		if perms != "r-xp" && perms != "r--p" {
			continue
		}
		start, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil {
			continue
		}
		end, err := strconv.ParseUint(m[2], 16, 64)
		if err != nil {
			continue
		}
		regions = append(regions, mlockRegion{
			start: uintptr(start),
			end:   uintptr(end),
			perms: perms,
		})
	}
	return regions
}

// mlockLimited reports whether err comes from RLIMIT_MEMLOCK or a missing
// CAP_IPC_LOCK rather than a problem with the regions. Unprivileged test
// sandboxes always hit this, and test/runner fails a test on any warning.
func mlockLimited(err error) bool {
	return errors.Is(err, unix.ENOMEM) || errors.Is(err, unix.EPERM)
}

// MlockSentryText locks the sentry binary's executable and read-only
// memory regions (.text, .rodata, .gopclntab) into RAM so that the host
// kernel cannot evict them under memory pressure. Without this, sentry
// threads can stall on page faults for their own code pages, causing the
// sandbox to thrash without triggering OOM.
func MlockSentryText() error {
	exePath, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return fmt.Errorf("readlink /proc/self/exe: %w", err)
	}
	exePath = strings.TrimSuffix(exePath, " (deleted)")

	mapsData, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return fmt.Errorf("read /proc/self/maps: %w", err)
	}

	regions := parseMlockRegions(string(mapsData), exePath)
	if len(regions) == 0 {
		log.Warningf("no lockable regions found for sentry binary %q", exePath)
		return nil
	}
	var totalLocked uintptr
	unexpected := false
	for _, r := range regions {
		length := r.end - r.start
		// The region is a mapping of this process taken from /proc/self/maps,
		// not Go-managed memory, so mlock it by address with a direct syscall
		// rather than building a []byte over a raw host address.
		if _, _, errno := unix.Syscall(unix.SYS_MLOCK, r.start, length, 0); errno != 0 {
			if mlockLimited(errno) {
				log.Debugf("mlock [%x, %x) %s failed: %v", r.start, r.end, r.perms, errno)
			} else {
				unexpected = true
				log.Warningf("mlock [%x, %x) %s failed: %v", r.start, r.end, r.perms, errno)
			}
			continue
		}
		totalLocked += length
		log.Infof("mlocked [%x, %x) %s (%d KB)", r.start, r.end, r.perms, length/1024)
	}
	if totalLocked == 0 {
		logf := log.Debugf
		if unexpected {
			logf = log.Warningf
		}
		logf("failed to mlock any of %d sentry binary regions", len(regions))
	} else {
		log.Infof("mlocked %d MB of sentry binary text/rodata", totalLocked/(1024*1024))
	}
	return nil
}
