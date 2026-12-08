// Copyright 2026 Dunkel Cloud GmbH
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

package openapi2dadl

import (
	"math/rand"
	"strings"
	"testing"
)

// Names and keys several naming tests share.
const (
	nameListC       = "list_c"
	keyGetB         = "GET /b"
	keyGetC         = "GET /c"
	groupDNS        = "dns"
	groupDNSRecords = "dns.records"
)

func TestNormalizeName(t *testing.T) {
	cases := map[string]string{
		groupDNSRecords:         "dns_records",
		"bulk-delete":           "bulk_delete",
		"Zero-Trust.Access":     "zero_trust_access",
		"..a--b__c..":           "a_b_c",
		"timeseries-groups/ip":  "timeseries_groups_ip",
		"":                      "",
		"日本":                    "",
		"v2.brand-protection.x": "v2_brand_protection_x",
	}
	for in, want := range cases {
		if got := normalizeName(in); got != want {
			t.Errorf("normalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPathName(t *testing.T) {
	cases := []struct {
		method, path string
		returns      int
		want         string
	}{
		{methodGet, "/zones/{zone_id}/rulesets", returnsUnknown, "list_zone_rulesets"},
		{methodGet, "/zones/{zone_id}/rulesets/{ruleset_id}", returnsUnknown, "get_zone_rulesets"},
		{methodGet, "/accounts/{account_id}/dns_settings", returnsOne, "get_account_dns_settings"},
		{methodGet, "/zones/{zone_id}/things/{thing_id}", returnsList, "list_zone_things"},
		{methodPost, "/accounts/{account_id}/access/apps", returnsUnknown, "create_account_access_apps"},
		{methodPut, "/accounts/{account_id}/dns_settings", returnsOne, "update_account_dns_settings"},
		{methodPatch, "/zones/{zone_id}/dns_settings", returnsUnknown, "edit_zone_dns_settings"},
		{methodDelete, "/accounts/{account_id}/logpush/jobs/{job_id}", returnsUnknown, "delete_account_logpush_jobs"},
		{methodGet, "/user", returnsUnknown, "list_user"},
		{methodGet, "/", returnsUnknown, "list_root"},
		{methodHead, "/things/{id}", returnsUnknown, "head_thing"},
		{methodGet, "/ips", returnsUnknown, "list_ips"},
	}
	for _, c := range cases {
		if got := pathName(c.method, c.path, c.returns); got != c.want {
			t.Errorf("pathName(%s %s, %d) = %q, want %q", c.method, c.path, c.returns, got, c.want)
		}
	}
}

func TestHashedNameIgnoresPlaceholderNames(t *testing.T) {
	a := hashedName(methodGet, "/zones/{zone_id}/records/{id}", returnsUnknown)
	b := hashedName(methodGet, "/zones/{zone_id}/records/{record_id}", returnsUnknown)
	if a != b {
		t.Errorf("renaming a placeholder changed the hashed name: %q vs %q", a, b)
	}
	if a == hashedName(methodDelete, "/zones/{zone_id}/records/{id}", returnsUnknown) {
		t.Error("the method must be part of the hash")
	}
}

func TestAssignNamesPriority(t *testing.T) {
	ops := []*namedOp{
		// A kept operation named from its path and a filtered one with the
		// same SDK name: the kept one keeps it.
		{Key: "GET /accounts/{a}/rules", Method: methodGet, Path: "/accounts/{a}/rules"},
		{Key: "GET /{x}/{y}/rules", Method: methodGet, Path: "/{x}/{y}/rules", Group: "account.rules", SDKVerb: verbList, Filtered: true},
		// Two kept ones, an SDK name and a path name: the SDK name wins.
		{Key: keyGetB, Method: methodGet, Path: "/b", Group: "c", SDKVerb: verbList},
		{Key: keyGetC, Method: methodGet, Path: "/c"},
	}
	if err := assignNames(ops); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, o := range ops {
		got[o.Key] = o.Name
	}
	if got["GET /accounts/{a}/rules"] != "list_account_rules" {
		t.Errorf("kept operation lost its name: %q", got["GET /accounts/{a}/rules"])
	}
	if got["GET /{x}/{y}/rules"] == "list_account_rules" {
		t.Error("the filtered operation must yield")
	}
	if got[keyGetB] != nameListC {
		t.Errorf("SDK name lost to a path name: %q", got[keyGetB])
	}
	if got[keyGetC] == nameListC {
		t.Error("the path name must yield to the SDK name")
	}
}

func TestAssignNamesCollisions(t *testing.T) {
	ops := []*namedOp{
		{Key: "GET /a/{id}/x", Method: methodGet, Path: "/a/{id}/x", Group: "g", SDKVerb: verbGet},
		{Key: "GET /a/{id}/y", Method: methodGet, Path: "/a/{id}/y", Group: "g", SDKVerb: verbGet},
		{Key: keyGetB, Method: methodGet, Path: "/b", Group: "h", SDKVerb: verbList},
		// Its path name equals the SDK name of the next one, which keeps it.
		{Key: keyGetC, Method: methodGet, Path: "/c", Group: "k", SDKVerb: verbGet},
		{Key: "GET /c2", Method: methodGet, Path: "/c2", Group: "k", SDKVerb: verbGet},
		{Key: "POST /list", Method: methodPost, Path: "/list", Group: "c", SDKVerb: verbList},
	}
	if err := assignNames(ops); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	seen := map[string]bool{}
	for _, o := range ops {
		got[o.Key] = o.Name
		if seen[o.Name] {
			t.Errorf("name %q given twice", o.Name)
		}
		seen[o.Name] = true
	}
	want := map[string]string{
		"GET /a/{id}/x": "list_a_x",
		"GET /a/{id}/y": "list_a_y",
		keyGetB:         "list_h",
		keyGetC:         hashedName(methodGet, "/c", returnsUnknown),
		"GET /c2":       "list_c2",
		"POST /list":    nameListC,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s → %q, want %q", k, got[k], w)
		}
	}
}

func TestAssignNamesOrderIndependent(t *testing.T) {
	build := func() []*namedOp {
		ops := make([]*namedOp, 0, 15)
		for _, p := range []string{"/x/{a}/one", "/x/{a}/two", "/y", "/y/{b}", "/z/{c}/one"} {
			for _, m := range []string{methodGet, methodPost, methodDelete} {
				ops = append(ops, &namedOp{Key: m + " " + p, Method: m, Path: p, Group: "grp", SDKVerb: strings.ToLower(m)})
			}
		}
		return ops
	}
	ref := build()
	if err := assignNames(ref); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, o := range ref {
		want[o.Key] = o.Name
	}
	rng := rand.New(rand.NewSource(1)) //nolint:gosec // G404: shuffling test input
	for i := 0; i < 50; i++ {
		ops := build()
		rng.Shuffle(len(ops), func(a, b int) { ops[a], ops[b] = ops[b], ops[a] })
		if err := assignNames(ops); err != nil {
			t.Fatal(err)
		}
		for _, o := range ops {
			if want[o.Key] != o.Name {
				t.Fatalf("order changed the name of %s: %q vs %q", o.Key, o.Name, want[o.Key])
			}
		}
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{groupDNS, groupDNS, true},
		{groupDNS, groupDNSRecords, false},
		{"dns.*", groupDNSRecords, true},
		{"dns.*", groupDNS, false},
		{"dns*", "dns-firewall", true},
		{"/zones/{zone_id}/dns_*", "/zones/{zone_id}/dns_settings/x", true},
		{"/{account_or_zone}/*", "/{account_or_zone}/{id}/a", true},
		{"*", "", true},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXbY", false},
		{"", "", true},
		{"", "a", false},
	}
	for _, c := range cases {
		if got := matchGlob(c.pattern, c.s); got != c.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", c.pattern, c.s, got, c.want)
		}
	}
}

func TestDescriptions(t *testing.T) {
	op := func(summary, desc string) sourceOp {
		return sourceOp{Method: methodGet, Path: "/p", Op: &Operation{Summary: summary, Description: desc}}
	}
	cases := []struct {
		o    sourceOp
		want string
	}{
		{op("", ""), "GET /p"},
		{op("List things", ""), "List things"},
		{op("List things", "List things."), "List things"},
		{op("Create an Account", "Create an Account. To create it, ask."), "Create an Account. To create it, ask."},
		{op("Get x", "Returns [the x](https://example.com) **now**.\n\nMore."), "Get x. Returns the x now."},
		{op("A\u0007b", ""), "Ab"},
	}
	for _, c := range cases {
		if got := toolDescription(c.o); got != c.want {
			t.Errorf("toolDescription(%q, %q) = %q, want %q", c.o.Op.Summary, c.o.Op.Description, got, c.want)
		}
	}
	long := strings.Repeat("word ", 200)
	if got := toolDescription(op(long, "")); len(got) > maxToolDescription || !strings.HasSuffix(got, "…") {
		t.Errorf("long description not cut: %d bytes", len(got))
	}
	if got := truncate(strings.Repeat("ä", 300), 100); len(got) > 100 || !strings.HasSuffix(got, "…") {
		t.Errorf("truncate broke a multi-byte rune or the limit: %q", got)
	}
	if got := paramDescription("Pick one. Or else.", []any{"a", "b"}); got != "Pick one. One of: a, b" {
		t.Errorf("paramDescription = %q", got)
	}
}
