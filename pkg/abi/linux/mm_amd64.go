// Copyright 2023 The gVisor Authors.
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

//go:build amd64
// +build amd64

package linux

// TASK_SIZE can be one of two values, corresponding to 4-level and 5-level
// paging.
//
// The array has to be sorted in decreasing order.
var feasibleTaskSizes = []uintptr{0xfffffffffff000, 0x7ffffffff000}

// Page fault error codes
const (
	X86_PF_PROT = 1 << iota
	X86_PF_WRITE
	X86_PF_USER
	X86_PF_RSVD
	X86_PF_INSTR
)

// x86 trap numbers (arch/x86/include/asm/trapnr.h). These are reported in
// sigcontext.trapno for synchronous signals.
const (
	X86_TRAP_DE = 0  // Divide error.
	X86_TRAP_DB = 1  // Debug.
	X86_TRAP_BP = 3  // Breakpoint (INT3).
	X86_TRAP_OF = 4  // Overflow.
	X86_TRAP_BR = 5  // Bound range exceeded.
	X86_TRAP_UD = 6  // Invalid opcode.
	X86_TRAP_GP = 13 // General protection fault.
	X86_TRAP_PF = 14 // Page fault.
	X86_TRAP_MF = 16 // x87 floating-point exception.
	X86_TRAP_AC = 17 // Alignment check.
	X86_TRAP_XF = 19 // SIMD floating-point exception.
)
