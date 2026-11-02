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

package ktime

import "testing"

type fakeClock struct {
	now int64
}

func (c *fakeClock) Now() Time { return FromNanoseconds(c.now) }

func (c *fakeClock) NewTimer(Listener) Timer { return nil }

func TestCoarseClock(t *testing.T) {
	under := &fakeClock{now: 100*TickNS + 7}
	c := NewCoarseClock(under, TickNS)

	for _, step := range []struct {
		name  string
		under int64
		want  int64
	}{
		{"first read", 100*TickNS + 7, 100*TickNS + 7},
		{"same tick", 100*TickNS + 900, 100*TickNS + 7},
		{"next tick", 101*TickNS + 3, 101*TickNS + 3},
		{"backward step", 50*TickNS + 5, 50*TickNS + 5},
		{"same tick after backward step", 50*TickNS + 600, 50*TickNS + 5},
	} {
		under.now = step.under
		if got := c.Now().Nanoseconds(); got != step.want {
			t.Errorf("%s: Now() = %d, want %d", step.name, got, step.want)
		}
	}
}
