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

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/donation"
	"gvisor.dev/gvisor/runsc/gvisorbinaries"
	"gvisor.dev/gvisor/runsc/specutils"
)

// profilingDriverVersions are the NVIDIA drivers that runsc-nvprofiler is
// qualified with.
var profilingDriverVersions = []string{"580.105.08", "595.71.05"}

// profilingSupported returns why runsc-nvprofiler cannot run on this host, or
// nil.
func profilingSupported(conf *config.Config, driverVersion string) error {
	if conf.Rootless {
		return fmt.Errorf("runsc-nvprofiler needs a root launcher")
	}
	if !slices.Contains(profilingDriverVersions, driverVersion) {
		return fmt.Errorf("NVIDIA driver %q is not qualified for runsc-nvprofiler, want one of %s", driverVersion, strings.Join(profilingDriverVersions, ", "))
	}
	return nil
}

// donateProfilingConnection gives a sandbox with --nvproxy-profiling=enable a
// connection to runsc-nvprofiler: it donates one end to the sandbox, and
// returns the other end for startNVProfiler. It returns nil if the sandbox
// runs without runsc-nvprofiler.
func donateProfilingConnection(conf *config.Config, args *Args, donations *donation.Agency) *os.File {
	if conf.NVProxyProfiling != config.NVProxyProfilingEnable || !specutils.NVProxyEnabled(args.Spec, conf) {
		return nil
	}
	if err := profilingSupported(conf, args.NvidiaDriverVersion); err != nil {
		log.Warningf("GPU profiling is unavailable in this sandbox: not starting runsc-nvprofiler: %v", err)
		return nil
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		log.Warningf("GPU profiling is unavailable in this sandbox: not starting runsc-nvprofiler: %v", err)
		return nil
	}
	donations.DonateAndClose("nvprofiling-fd", os.NewFile(uintptr(pair[1]), "nvprofiling"))
	return os.NewFile(uintptr(pair[0]), "nvprofiler")
}

// startNVProfiler starts runsc-nvprofiler as nobody with only CAP_PERFMON, in
// the PID namespace and cgroup of the sandbox process pid, so that it exits
// with the sandbox. It does not wait for runsc-nvprofiler: if it fails, only
// the profiling requests of the sandbox fail.
func startNVProfiler(args *Args, peer *os.File, pid int) error {
	bin, err := gvisorbinaries.NVProfiler.Path()
	if err != nil {
		return err
	}
	const nobody = 65534
	cmd := exec.Command(bin)
	// runsc-nvprofiler serves one request at a time. With more Ps, the threads
	// of GC workers would accumulate in the cgroup of the sandbox.
	cmd.Env = gvisorbinaries.WithEnforceRelease([]string{"GOMAXPROCS=1"})
	cmd.ExtraFiles = []*os.File{peer}
	cmd.SysProcAttr = &unix.SysProcAttr{
		Setsid:      true,
		Credential:  &syscall.Credential{Uid: nobody, Gid: nobody},
		AmbientCaps: []uintptr{unix.CAP_PERFMON},
	}
	if args.CloneIntoCgroupFD != nil {
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(args.CloneIntoCgroupFD.Fd())
	}
	ns := specs.LinuxNamespace{Type: specs.PIDNamespace, Path: fmt.Sprintf("/proc/%d/ns/pid", pid)}
	if err := specutils.StartInNS(cmd, []specs.LinuxNamespace{ns}); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
