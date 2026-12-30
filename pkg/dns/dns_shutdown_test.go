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

package dns

import (
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/util/workqueue"
)

type shutdownTestQueue struct {
	workqueue.TypedDelayingInterface[any]
	getStarted chan struct{}
	once       sync.Once
}

func (q *shutdownTestQueue) Get() (any, bool) {
	q.once.Do(func() { close(q.getStarted) })
	return q.TypedDelayingInterface.Get()
}

func TestDNSResolverShutdown(t *testing.T) {
	for _, name := range []string{"empty queue", "delayed refresh", "already stopped"} {
		t.Run(name, func(t *testing.T) {
			q := &shutdownTestQueue{
				TypedDelayingInterface: workqueue.NewTypedDelayingQueue[any](),
				getStarted:             make(chan struct{}),
			}
			if name == "delayed refresh" {
				q.AddAfter(&DomainInfo{Domain: "example.test"}, time.Hour)
			}
			r := &DNSResolver{refreshQueue: q}
			stop := make(chan struct{})
			done := make(chan struct{})
			var stopOnce sync.Once
			stopResolver := func() { stopOnce.Do(func() { close(stop) }) }
			t.Cleanup(func() {
				stopResolver()
				// Unblock the worker even when testing an implementation that fails to stop.
				q.ShutDown()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("resolver did not exit after queue shutdown")
				}
			})
			if name == "already stopped" {
				stopResolver()
			}
			go func() {
				r.StartDnsResolver(stop)
				close(done)
			}()
			if name != "already stopped" {
				select {
				case <-q.getStarted:
				case <-time.After(5 * time.Second):
					t.Fatal("resolver did not enter queue.Get")
				}
				stopResolver()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("resolver did not exit after stop was closed")
			}
			if !q.ShuttingDown() {
				t.Error("refresh queue was not shut down")
			}
		})
	}
}
