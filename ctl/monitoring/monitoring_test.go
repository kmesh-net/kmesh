/*
 * Copyright The Kmesh Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package monitoring

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"kmesh.net/kmesh/pkg/kube"
)

func TestGetKmeshDaemonPod(t *testing.T) {
	tests := []struct {
		args     []string
		wantPod  string
		wantBool bool
	}{
		{nil, "", false},
		{[]string{}, "", false},
		{[]string{"kmesh-daemon-abc"}, "kmesh-daemon-abc", true},
		{[]string{"--accesslog"}, "", false},
		{[]string{"some--thing"}, "some--thing", true},
		{[]string{"mypod"}, "mypod", true},
	}
	for _, tt := range tests {
		pod, ok := getKmeshDaemonPod(tt.args)
		if pod != tt.wantPod || ok != tt.wantBool {
			t.Errorf("getKmeshDaemonPod(%v) = (%q, %v), want (%q, %v)",
				tt.args, pod, ok, tt.wantPod, tt.wantBool)
		}
	}
}

func TestNewCmd(t *testing.T) {
	cmd := NewCmd()
	if cmd.Use != "monitoring" {
		t.Fatalf("Use = %q, want %q", cmd.Use, "monitoring")
	}
	for _, name := range []string{"accesslog", "all", "workloadMetrics", "connectionMetrics"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Errorf("--%s flag not defined", name)
		}
	}
}

func TestApplyToAllDaemons(t *testing.T) {
	flags := triggers{accesslog: "disable"}

	tests := []struct {
		name     string
		podNames []string
		failOn   map[string]bool
		wantErr  string
	}{
		{
			name:     "every daemon succeeds",
			podNames: []string{"kmesh-aaa", "kmesh-bbb", "kmesh-ccc"},
		},
		{
			name:     "a failing daemon does not stop the rest",
			podNames: []string{"kmesh-aaa", "kmesh-bbb", "kmesh-ccc"},
			failOn:   map[string]bool{"kmesh-bbb": true},
			wantErr:  "failed to update 1 of 3 kmesh daemons: kmesh-bbb",
		},
		{
			name:     "every failing daemon is reported",
			podNames: []string{"kmesh-aaa", "kmesh-bbb", "kmesh-ccc"},
			failOn:   map[string]bool{"kmesh-aaa": true, "kmesh-ccc": true},
			wantErr:  "failed to update 2 of 3 kmesh daemons: kmesh-aaa, kmesh-ccc",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var visited []string
			original := setObservability
			setObservability = func(cli kube.CLIClient, podName, info, observablityType, pattern string) error {
				visited = append(visited, podName)
				if tt.failOn[podName] {
					return fmt.Errorf("received status code 501")
				}
				return nil
			}
			defer func() { setObservability = original }()

			cmd := NewCmd()
			var stderr bytes.Buffer
			cmd.SetErr(&stderr)

			err := applyToAllDaemons(cmd, nil, tt.podNames, flags)

			if !reflect.DeepEqual(visited, tt.podNames) {
				t.Errorf("visited %v, want every daemon %v", visited, tt.podNames)
			}

			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("got error %v, want nil", err)
				}
				return
			}

			if err == nil {
				t.Fatalf("got nil error, want %q", tt.wantErr)
			}
			if err.Error() != tt.wantErr {
				t.Errorf("got error %q, want %q", err, tt.wantErr)
			}
			for podName := range tt.failOn {
				if !strings.Contains(stderr.String(), podName) {
					t.Errorf("stderr %q does not mention failing daemon %s", stderr.String(), podName)
				}
			}
		})
	}
}
