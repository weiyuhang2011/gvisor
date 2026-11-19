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

// Binary runsc-nvprofiler is the per-sandbox sidecar that allocates NVIDIA
// profiler objects and locks GPU clocks to boost on behalf of nvproxy.
package main

import (
	"fmt"
	"os"

	"gvisor.dev/gvisor/runsc/gvisorbinaries"
	"gvisor.dev/gvisor/runsc/nvprofiler"
)

// connFD is the connection to the sandbox, inherited from runsc.
const connFD = 3

func main() {
	gvisorbinaries.VerifyMatchingRelease(&gvisorbinaries.NVProfiler)
	if err := nvprofiler.Confine(connFD); err != nil {
		fmt.Fprintf(os.Stderr, "runsc-nvprofiler: %v\n", err)
		os.Exit(1)
	}
	if err := nvprofiler.Serve(connFD); err != nil {
		fmt.Fprintf(os.Stderr, "runsc-nvprofiler: %v\n", err)
		os.Exit(1)
	}
}
