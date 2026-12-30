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

package workload

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"kmesh.net/kmesh/api/v2/workloadapi"
)

func TestResolvedDomainChansRemoveOnlyIfSame(t *testing.T) {
	r := newResolvedDomainChans()
	uid := "uid-1"

	oldCh := r.register(uid)
	newCh := r.register(uid)

	// a late cleanup of the old channel must not drop the newer one
	r.remove(uid, oldCh)
	got, ok := r.get(uid)
	assert.True(t, ok)
	assert.Equal(t, newCh, got)

	r.remove(uid, newCh)
	_, ok = r.get(uid)
	assert.False(t, ok)
}

// Processor and dnsController use the same resolvedDomainChans from different
// goroutines. Run with -race: unsynchronized access or closing a channel that
// the other side is sending on would fail here.
func TestResolvedDomainChansConcurrentAccess(t *testing.T) {
	r := newResolvedDomainChans()
	var wg sync.WaitGroup

	for i := 0; i < 50; i++ {
		uid := fmt.Sprintf("uid-%d", i%5)
		wg.Add(2)

		// processor side: register, wait for the resolved workload or time out
		go func() {
			defer wg.Done()
			ch := r.register(uid)
			select {
			case <-ch:
			case <-time.After(time.Millisecond):
			}
			r.remove(uid, ch)
		}()

		// dns side: look up the channel, send with a timeout, clean up
		go func() {
			defer wg.Done()
			if ch, ok := r.get(uid); ok {
				select {
				case ch <- &workloadapi.Workload{Uid: uid}:
				case <-time.After(time.Millisecond):
				}
				r.remove(uid, ch)
			}
		}()
	}
	wg.Wait()

	assert.Empty(t, r.chans)
}
