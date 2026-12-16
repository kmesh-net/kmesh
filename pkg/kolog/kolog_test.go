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

package kolog

import (
	"bytes"
	"os"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetBootTime(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux procfs")
	}

	// Prevent finalizers from closing leaked files between calls.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	countStatFiles := func() int {
		t.Helper()
		entries, err := os.ReadDir("/proc/self/fd")
		require.NoError(t, err)
		count := 0
		for _, entry := range entries {
			target, err := os.Readlink("/proc/self/fd/" + entry.Name())
			if os.IsNotExist(err) {
				continue // ReadDir closed its own descriptor.
			}
			require.NoError(t, err)
			if target == "/proc/stat" {
				count++
			}
		}
		return count
	}

	before := countStatFiles()
	for i := 0; i < 8; i++ {
		bootTime, err := getBootTime()
		require.NoError(t, err)
		assert.False(t, bootTime.IsZero())
		assert.True(t, bootTime.Before(time.Now()))
	}
	assert.Equal(t, before, countStatFiles(), "getBootTime leaked /proc/stat descriptors")
}

func TestTimeParse(t *testing.T) {
	bootTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	timestamp := uint64(5_000_000) // 5 seconds in microseconds
	parsedTime := timeParse(timestamp, bootTime)
	expectedTime := bootTime.Add(5 * time.Second)
	assert.Equal(t, expectedTime, parsedTime)
}

func TestParseKmsgLine(t *testing.T) {
	bootTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	appStartTimestamp := uint64(1_000_000)

	var output bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&output)
	previous := log
	log = logrus.NewEntry(logger)
	t.Cleanup(func() { log = previous })

	for _, tc := range []struct {
		name string
		line string
		want string
	}{
		{"malformed", "short,line", ""},
		{"invalid timestamp", "6,100,invalid_ts,flags;message", "Parse timestamp error"},
		{"before startup", "6,100,500000,flags;Kmesh_module log message", ""},
		{"other module", "6,100,2000000,flags;other module", ""},
		{"valid", "6,100,2000000,flags;Kmesh_module initialized\n", "[2026-01-01 00:00:02] 6,100,2000000,flags;Kmesh_module initialized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output.Reset()
			parseKmsgLine(tc.line, bootTime, appStartTimestamp)
			if tc.want == "" {
				assert.Empty(t, output.String())
			} else {
				assert.Contains(t, output.String(), tc.want)
			}
		})
	}
}
