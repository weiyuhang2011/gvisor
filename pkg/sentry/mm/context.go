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

package mm

import (
	"gvisor.dev/gvisor/pkg/context"
)

// contextID is this package's type for context.Context.Value keys.
type contextID int

const (
	// CtxAddressSpaceRandomizationDisabled is a Context.Value key for a bool
	// indicating whether address space layout randomization (ASLR) is disabled
	// for the sandbox. When absent, ASLR is enabled (the default).
	CtxAddressSpaceRandomizationDisabled contextID = iota
)

// AddressSpaceRandomizationEnabled returns whether address space layout
// randomization (ASLR) should be applied to layouts created for ctx. It
// corresponds to /proc/sys/kernel/randomize_va_space being nonzero.
func AddressSpaceRandomizationEnabled(ctx context.Context) bool {
	if v := ctx.Value(CtxAddressSpaceRandomizationDisabled); v != nil {
		return !v.(bool)
	}
	return true
}
