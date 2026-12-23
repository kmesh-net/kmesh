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

package ads

import (
	"testing"

	config_route_v3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
)

func headerRoute(name, cluster string) *config_route_v3.Route {
	return &config_route_v3.Route{
		Name: name,
		Match: &config_route_v3.RouteMatch{
			PathSpecifier: &config_route_v3.RouteMatch_Prefix{Prefix: "/"},
			Headers: []*config_route_v3.HeaderMatcher{
				{
					Name:                 "x-version",
					HeaderMatchSpecifier: &config_route_v3.HeaderMatcher_ExactMatch{ExactMatch: "v2"},
				},
			},
		},
		Action: &config_route_v3.Route_Route{
			Route: &config_route_v3.RouteAction{
				ClusterSpecifier: &config_route_v3.RouteAction_Cluster{Cluster: cluster},
			},
		},
	}
}

func defaultRoute(name, cluster string) *config_route_v3.Route {
	return &config_route_v3.Route{
		Name: name,
		Match: &config_route_v3.RouteMatch{
			PathSpecifier: &config_route_v3.RouteMatch_Prefix{Prefix: "/"},
		},
		Action: &config_route_v3.Route_Route{
			Route: &config_route_v3.RouteAction{
				ClusterSpecifier: &config_route_v3.RouteAction_Cluster{Cluster: cluster},
			},
		},
	}
}

// When every route has header matches there is no default route, so no nil
// route must be appended to the translated virtual host.
func TestNewApiRouteConfigurationNoNilDefaultRoute(t *testing.T) {
	tests := []struct {
		name   string
		routes []*config_route_v3.Route
		want   []string
	}{
		{
			name:   "all routes have header matches",
			routes: []*config_route_v3.Route{headerRoute("header-route", "cluster-v2")},
			want:   []string{"header-route"},
		},
		{
			name:   "no routes",
			routes: nil,
			want:   nil,
		},
		{
			name: "default route is moved to the end",
			routes: []*config_route_v3.Route{
				defaultRoute("default-route", "cluster-v1"),
				headerRoute("header-route", "cluster-v2"),
			},
			want: []string{"header-route", "default-route"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := newApiRouteConfiguration(&config_route_v3.RouteConfiguration{
				Name: "test",
				VirtualHosts: []*config_route_v3.VirtualHost{
					{Name: "host", Domains: []string{"*"}, Routes: tt.routes},
				},
			})
			routes := got.GetVirtualHosts()[0].GetRoutes()
			if len(routes) != len(tt.want) {
				t.Fatalf("translated %d routes, want %d: %v", len(routes), len(tt.want), routes)
			}
			for i, route := range routes {
				if route == nil {
					t.Fatalf("route %d is nil", i)
				}
				if route.GetName() != tt.want[i] {
					t.Errorf("route %d = %q, want %q", i, route.GetName(), tt.want[i])
				}
			}
		})
	}
}
