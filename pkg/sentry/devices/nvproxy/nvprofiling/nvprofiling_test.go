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

package nvprofiling

import "testing"

func TestRoundTrip(t *testing.T) {
	r := Request{Op: OpProfile, Root: 1, Parent: 2, Object: 3, TargetRoot: 4, TargetContext: 5}
	b := r.Encode()
	if got, ok := DecodeRequest(b[:]); !ok || got != r {
		t.Errorf("DecodeRequest(Encode(%+v)) = %+v, %t", r, got, ok)
	}
	rep := Reply{Status: 0x1b, Handle: 7}
	rb := rep.Encode()
	if got, ok := DecodeReply(rb[:]); !ok || got != rep {
		t.Errorf("DecodeReply(Encode(%+v)) = %+v, %t", rep, got, ok)
	}
}

func TestDecodeRejectsWrongSize(t *testing.T) {
	if _, ok := DecodeRequest(make([]byte, RequestSize-1)); ok {
		t.Error("DecodeRequest accepted a short request")
	}
	if _, ok := DecodeRequest(make([]byte, RequestSize+1)); ok {
		t.Error("DecodeRequest accepted a long request")
	}
	if _, ok := DecodeReply(make([]byte, ReplySize+1)); ok {
		t.Error("DecodeReply accepted a long reply")
	}
}

func TestFiles(t *testing.T) {
	for _, tc := range []struct {
		r    Request
		want int
	}{
		{Request{Op: OpProfile}, 1},
		{Request{Op: OpProfile, TargetRoot: 4, TargetContext: 5}, 2},
		{Request{Op: OpLockBoost}, 1},
	} {
		if got := tc.r.Files(); got != tc.want {
			t.Errorf("%+v.Files() = %d, want %d", tc.r, got, tc.want)
		}
	}
}
