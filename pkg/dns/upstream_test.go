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
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func startUpstreamTestServer(t *testing.T, answers int, tcpEnabled bool, network ...string) (string, *atomic.Int32) {
	t.Helper()
	listenNetwork, listenAddress := "tcp", "127.0.0.1:0"
	if len(network) > 0 {
		listenNetwork, listenAddress = network[0], "[::1]:0"
	}
	tcp, err := net.Listen(listenNetwork, listenAddress)
	if err != nil {
		t.Fatal(err)
	}
	address := tcp.Addr().String()
	udpNetwork := "udp"
	if listenNetwork == "tcp6" {
		udpNetwork = "udp6"
	}
	udp, err := net.ListenPacket(udpNetwork, address)
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	tcpQueries := &atomic.Int32{}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg).SetReply(req)
		for i := 1; i <= answers; i++ {
			resp.Answer = append(resp.Answer, &dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(i))})
		}
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			resp.Truncate(512)
		} else {
			tcpQueries.Add(1)
		}
		if err := w.WriteMsg(resp); err != nil {
			t.Errorf("write DNS reply: %v", err)
		}
	})
	servers := []*dns.Server{{PacketConn: udp, Handler: handler}}
	if tcpEnabled {
		servers = append(servers, &dns.Server{Listener: tcp, Handler: handler})
	} else {
		tcp.Close()
	}
	for _, server := range servers {
		ready := make(chan struct{})
		done := make(chan error, 1)
		server.NotifyStartedFunc = func() { close(ready) }
		go func() { done <- server.ActivateAndServe() }()
		t.Cleanup(func() {
			if err := server.Shutdown(); err != nil {
				t.Error(err)
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Fatal("DNS server startup timed out")
		}
	}
	return address, tcpQueries
}

func TestUpstreamTCPFallback(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		answers                  int
		tcpEnabled, nextUpstream bool
		wantAnswers, wantRcode   int
		wantTCP                  int32
	}{
		{"small UDP reply", 1, true, false, 1, dns.RcodeSuccess, 0},
		{"truncated UDP reply", 40, true, false, 40, dns.RcodeSuccess, 1},
		{"TCP unavailable", 40, false, false, 0, dns.RcodeServerFailure, 0},
		{"TCP failure tries next upstream", 40, false, true, 1, dns.RcodeSuccess, 0},
		{"udp4 uses tcp4", 40, true, false, 40, dns.RcodeSuccess, 1},
		{"udp6 uses tcp6", 40, true, false, 40, dns.RcodeSuccess, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var address string
			var tcpQueries *atomic.Int32
			if tc.name == "udp6 uses tcp6" {
				address, tcpQueries = startUpstreamTestServer(t, tc.answers, tc.tcpEnabled, "tcp6")
			} else {
				address, tcpQueries = startUpstreamTestServer(t, tc.answers, tc.tcpEnabled)
			}
			r := NewUpstreamResolver(address)
			r.Client.Timeout = time.Second
			if tc.name == "udp4 uses tcp4" {
				r.Client.Net = "udp4"
			} else if tc.name == "udp6 uses tcp6" {
				r.Client.Net = "udp6"
			}
			if tc.nextUpstream {
				next, _ := startUpstreamTestServer(t, 1, true)
				r.WithUpstreams(next)
			}
			req := new(dns.Msg).SetQuestion("many-backends.example.", dns.TypeA)
			resp, err := r.Resolve(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp == nil {
				t.Fatal("nil DNS response")
			}
			t.Logf("answers=%d, truncated=%t, rcode=%d, TCP queries=%d", len(resp.Answer), resp.Truncated, resp.Rcode, tcpQueries.Load())
			if resp.Truncated || len(resp.Answer) != tc.wantAnswers || resp.Rcode != tc.wantRcode {
				t.Errorf("want a complete response with %d answers and rcode %d", tc.wantAnswers, tc.wantRcode)
			}
			if tcpQueries.Load() != tc.wantTCP {
				t.Errorf("TCP queries=%d, want %d", tcpQueries.Load(), tc.wantTCP)
			}
			wantNet := ""
			if tc.name == "udp4 uses tcp4" {
				wantNet = "udp4"
			}
			if tc.name == "udp6 uses tcp6" {
				wantNet = "udp6"
			}
			if r.Client.Net != wantNet {
				t.Errorf("shared client transport changed to %q, want %q", r.Client.Net, wantNet)
			}
		})
	}
}
