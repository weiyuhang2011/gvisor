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
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// Confine checks that runsc-nvprofiler holds exactly CAP_PERFMON, which the
// launcher grants it as an ambient capability of user nobody, and restricts
// it to the syscalls that serving conn needs.
func Confine(conn int) error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	var want [2]uint32
	want[unix.CAP_PERFMON/32] = 1 << (unix.CAP_PERFMON % 32)
	for i := range data {
		if data[i].Effective != want[i] || data[i].Permitted != want[i] {
			return fmt.Errorf("want only CAP_PERFMON, have capabilities %+v", data)
		}
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_DUMPABLE: %w", err)
	}
	program := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{{Rules: rules(conn), Action: seccomp.Allow}},
	}
	return program.Install(nil /* timer */)
}
