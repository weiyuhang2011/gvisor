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

package sentryapi

import (
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/seccheck"
)

func TestSetSandboxIdentity(t *testing.T) {
	const (
		sandboxID    = "runtime-sandbox"
		podNamespace = "sandbox-default"
		podName      = "workload"
	)
	config := seccheck.SessionConfig{
		Sinks: []seccheck.SinkConfig{
			{
				Name: "remote",
				Config: map[string]any{
					"endpoint":   "/tmp/remote.sock",
					"sandbox_id": "forged",
				},
			},
			{Name: "remote"},
			{
				Name: "null",
				Config: map[string]any{
					"sandbox_id": "untouched",
				},
			},
		},
	}
	SetSandboxIdentity(&config, sandboxID, podNamespace, podName)

	if got := config.Sinks[0].Config["sandbox_id"]; got != sandboxID {
		t.Fatalf("sandbox ID, want: %q, got: %q", sandboxID, got)
	}
	if got := config.Sinks[1].Config["sandbox_id"]; got != sandboxID {
		t.Fatalf("sandbox ID in newly allocated config, want: %q, got: %q", sandboxID, got)
	}
	for i := 0; i < 2; i++ {
		for key, want := range map[string]string{
			"pod_namespace": podNamespace,
			"pod_name":      podName,
		} {
			if got := config.Sinks[i].Config[key]; got != want {
				t.Fatalf("remote sink %d %s, want: %q, got: %q", i, key, want, got)
			}
		}
	}
	if got := config.Sinks[2].Config["sandbox_id"]; got != "untouched" {
		t.Fatalf("non-remote sandbox ID changed, want: %q, got: %q", "untouched", got)
	}
}

func TestSetSandboxIdentityMissingPodMetadata(t *testing.T) {
	for _, test := range []struct {
		name, namespace, pod string
	}{
		{name: "no Pod"},
		{name: "namespace only", namespace: "sandbox-default"},
		{name: "name only", pod: "workload"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := seccheck.SessionConfig{
				Sinks: []seccheck.SinkConfig{
					{Name: "remote"},
					{
						Name: "remote",
						Config: map[string]any{
							"sandbox_id":    "old-sandbox",
							"pod_namespace": "old-namespace",
							"pod_name":      "old-pod",
						},
					},
				},
			}
			SetSandboxIdentity(&config, "runtime-sandbox", test.namespace, test.pod)
			for i, sink := range config.Sinks {
				if got := sink.Config["sandbox_id"]; got != "runtime-sandbox" {
					t.Errorf("remote sink %d sandbox ID = %v, want runtime-sandbox", i, got)
				}
				for key, want := range map[string]string{"pod_namespace": test.namespace, "pod_name": test.pod} {
					got, exists := sink.Config[key]
					if want == "" {
						if exists {
							t.Errorf("remote sink %d has missing metadata %s = %v", i, key, got)
						}
					} else if got != want {
						t.Errorf("remote sink %d %s = %v, want %q", i, key, got, want)
					}
				}
			}
		})
	}
}
