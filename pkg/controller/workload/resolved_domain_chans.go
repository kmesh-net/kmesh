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
	"sync"

	"kmesh.net/kmesh/api/v2/workloadapi"
)

// resolvedDomainChans maps a workload uid to the channel the dns controller
// uses to hand the resolved workload back to the processor. It is shared by
// dnsController and Processor, which run on different goroutines, so every
// access goes through its own lock.
//
// Channels are never closed. The sender uses a send timeout and the receiver
// uses a resolve timeout, so neither side can block forever, and closing
// would race with a send from the other side.
type resolvedDomainChans struct {
	mu    sync.Mutex
	chans map[string]chan *workloadapi.Workload
}

func newResolvedDomainChans() *resolvedDomainChans {
	return &resolvedDomainChans{
		chans: make(map[string]chan *workloadapi.Workload),
	}
}

// register creates and stores a channel for uid, replacing any previous one.
func (r *resolvedDomainChans) register(uid string) chan *workloadapi.Workload {
	ch := make(chan *workloadapi.Workload)
	r.mu.Lock()
	r.chans[uid] = ch
	r.mu.Unlock()
	return ch
}

// get returns the channel currently registered for uid.
func (r *resolvedDomainChans) get(uid string) (chan *workloadapi.Workload, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch, ok := r.chans[uid]
	return ch, ok
}

// remove deletes the entry for uid only if it still holds ch, so a late
// cleanup cannot drop a newer channel registered for the same uid.
func (r *resolvedDomainChans) remove(uid string, ch chan *workloadapi.Workload) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.chans[uid]; ok && cur == ch {
		delete(r.chans, uid)
	}
}
