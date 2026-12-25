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

package auth

import (
	"testing"

	"kmesh.net/kmesh/api/v2/workloadapi/security"
)

// Istio converts a wildcard "*" principal/namespace into a StringMatch with
// an empty suffix; it must match every identity/namespace.
func TestWildcardStringMatch(t *testing.T) {
	wildcardSuffix := []*security.StringMatch{
		{MatchType: &security.StringMatch_Suffix{Suffix: ""}},
	}
	wildcardPrefix := []*security.StringMatch{
		{MatchType: &security.StringMatch_Prefix{Prefix: ""}},
	}
	for name, wildcard := range map[string][]*security.StringMatch{
		"empty suffix": wildcardSuffix,
		"empty prefix": wildcardPrefix,
	} {
		if !internalMatchPrincipal("cluster.local/ns/app/sa/web", wildcard) {
			t.Errorf("%s: wildcard principal did not match identity", name)
		}
		if !internalMatchNamespace("app", wildcard) {
			t.Errorf("%s: wildcard namespace did not match namespace", name)
		}
	}

	// An empty exact value must still only match the empty string.
	emptyExact := []*security.StringMatch{
		{MatchType: &security.StringMatch_Exact{Exact: ""}},
	}
	if internalMatchPrincipal("cluster.local/ns/app/sa/web", emptyExact) {
		t.Errorf("empty exact principal matched a non-empty identity")
	}
	if internalMatchNamespace("app", emptyExact) {
		t.Errorf("empty exact namespace matched a non-empty namespace")
	}

	// Non-empty prefix/suffix/exact behaviour is unchanged.
	if !internalMatchPrincipal("cluster.local/ns/app/sa/web", []*security.StringMatch{
		{MatchType: &security.StringMatch_Suffix{Suffix: "/sa/web"}},
	}) {
		t.Errorf("suffix principal did not match")
	}
	if internalMatchNamespace("app", []*security.StringMatch{
		{MatchType: &security.StringMatch_Exact{Exact: "other"}},
	}) {
		t.Errorf("exact namespace matched a different namespace")
	}

	// A StringMatch with no match type set only matches the empty string.
	noType := []*security.StringMatch{{}}
	if internalMatchPrincipal("cluster.local/ns/app/sa/web", noType) {
		t.Errorf("typeless principal matched a non-empty identity")
	}
	if !internalMatchNamespace("", noType) {
		t.Errorf("typeless namespace did not match the empty namespace")
	}
	if !internalMatchNamespace("app", []*security.StringMatch{
		{MatchType: &security.StringMatch_Prefix{Prefix: "ap"}},
	}) {
		t.Errorf("prefix namespace did not match")
	}
	if !internalMatchNamespace("app", []*security.StringMatch{
		{MatchType: &security.StringMatch_Suffix{Suffix: "pp"}},
	}) {
		t.Errorf("suffix namespace did not match")
	}
	if !internalMatchPrincipal("cluster.local/ns/app/sa/web", []*security.StringMatch{
		{MatchType: &security.StringMatch_Exact{Exact: "cluster.local/ns/app/sa/web"}},
	}) {
		t.Errorf("exact principal did not match")
	}
}
