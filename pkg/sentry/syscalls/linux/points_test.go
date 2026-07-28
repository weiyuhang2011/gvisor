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

package linux

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

func TestMarshalSockAddr(t *testing.T) {
	for _, test := range []struct {
		name string
		addr linux.SockAddr
		want []byte
	}{
		{
			name: "nil",
			addr: nil,
			want: nil,
		},
		{
			name: "IPv4",
			addr: &linux.SockAddrInet{
				Family: linux.AF_INET,
				Addr:   linux.InetAddr{127, 0, 0, 1},
			},
			want: []byte{2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := marshalSockAddr(test.addr); !bytes.Equal(got, test.want) {
				t.Fatalf("marshalSockAddr(%T) = %v, want %v", test.addr, got, test.want)
			}
		})
	}
}
