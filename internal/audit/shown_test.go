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

package audit

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestSecretName pins which argument names count as secret: by their last
// words, whatever way they are written.
func TestSecretName(t *testing.T) {
	for _, name := range strings.Fields("password PASSWORD new_password newPassword user.password secret client_secret clientSecret token accessToken access_token refresh-token bottoken api_key apikey apiKey x-api-key X-API-KEY private_key secret_access_key credential credentials authorization Proxy-Authorization cookie pwd passphrase " +
		"root_pass ssl_key cipassword password_new password_old preshared-key auth_key server.privkey licenseKey authinfo OneTimeSecretID newpassword dbpassword clientsecret SMTPPassword AWSSecretKey password_confirmation secret_value user[password] tls.key client_key Set-Cookie " + strings.Repeat("a", 5000) + "_password") {
		if !SecretName(name) {
			t.Errorf("%.80s is not taken for a secret", name)
		}
	}
	for _, name := range strings.Fields("name key keyword monkey page_token nextToken next_page_token max_tokens maxTokens max_completion_tokens budget_tokens pagination_token token_type password_policy secret_name author tokenizer bypass compass public_key ssh_key primary_key sort_key URLs") {
		if SecretName(name) {
			t.Errorf("%s is taken for a secret", name)
		}
	}
	if SecretName("") {
		t.Error("the empty name is taken for a secret")
	}
}

// TestShownParams_RedactsOnEveryLevel pins that a secret inside an object or
// a list is redacted like one at the top.
func TestShownParams_RedactsOnEveryLevel(t *testing.T) {
	var params map[string]any
	in := `{"user":"bob","client_secret":"v1","body":{"password":"v2","list":[{"api_key":"v3","n":1.5}]},"headers":{"Authorization":"v4"},"credentials":{"a":"v5"},"token":"","secret":null,"reset_password":true,"env":[{"name":"DB_PASSWORD","value":"v6"},{"name":"LEVEL","value":"debug"},{"Value":"v7","Key":"api_key"}]}`
	if err := json.Unmarshal([]byte(in), &params); err != nil {
		t.Fatal(err)
	}
	shown, err := json.Marshal(ShownParams(params, EntryParams))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"body":{"list":[{"api_key":"[REDACTED]","n":1.5}],"password":"[REDACTED]"},"client_secret":"[REDACTED]","credentials":"[REDACTED]","env":[{"name":"DB_PASSWORD","value":"[REDACTED]"},{"name":"LEVEL","value":"debug"},{"Key":"api_key","Value":"[REDACTED]"}],"headers":{"Authorization":"[REDACTED]"},"reset_password":true,"secret":null,"token":"","user":"bob"}`
	if string(shown) != want {
		t.Errorf("shown = %s\nwant    %s", shown, want)
	}
	if again, _ := json.Marshal(params); !strings.Contains(string(again), "v2") {
		t.Error("the arguments of the call were changed")
	}
	if got := ShownParams(nil, EntryParams); got != nil {
		t.Errorf("nil = %v", got)
	}
}

// TestShownParams_Bounded pins that the arguments kept are bounded whatever
// their shape: long texts, names and numbers, many members, deep nesting, a
// part that contains itself.
func TestShownParams_Bounded(t *testing.T) {
	long := strings.Repeat("\u00e4", 5<<20)
	many, names := make([]any, 300_000), map[string]any{}
	for i := range many {
		many[i] = "0123456789"
		names[fmt.Sprintf("%d%s", i, long[:100])] = i
	}
	escapes := make([]any, 500)
	for i := range escapes {
		escapes[i] = strings.Repeat("\x01", 4000)
	}
	deep := map[string]any{}
	for range 10_000 {
		deep = map[string]any{"d": deep}
	}
	loop := map[string]any{"text": "x"}
	loop["self"], loop["list"] = loop, []any{loop, loop}
	for name, params := range map[string]map[string]any{
		"long text":   {"a": long},
		"escapes":     {"a": strings.Repeat("\x01", 1<<20), "b": strings.Repeat("<\xff\n\u2028", 1<<20)},
		"escape list": {"a": escapes},
		"long name":   {long: 1},
		"long number": {"a": json.Number(strings.Repeat("1", 10<<20))},
		"many values": {"a": many},
		"many names":  names,
		"deep":        deep,
		"loop":        loop,
		"other types": {"a": strings.Fields(strings.Repeat("abc ", 1<<20))},
	} {
		for _, limit := range []ParamLimit{EntryParams, DeniedParams} {
			got, err := json.Marshal(ShownParams(params, limit))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			// Quotes, commas and the last notes come on top.
			if most := limit.Total + 10*limit.Values + 500; len(got) > most {
				t.Errorf("%s: %d bytes kept, want at most %d", name, len(got), most)
			}
		}
	}
	const digest = "10485760 bytes, sha256 "
	if got, _ := ShownParams(map[string]any{"a": long}, EntryParams)["a"].(string); !strings.HasPrefix(got, "\u00e4\u00e4") || !strings.Contains(got, digest) || !json.Valid([]byte(`"`+got+`"`)) {
		t.Errorf("a long text is shown as %.60s ... %s", got, got[max(0, len(got)-120):])
	}
}

// TestBounded pins that no text of an entry grows with what a caller sent.
func TestBounded(t *testing.T) {
	long := strings.Repeat("x", 1<<20)
	metadata := map[string]string{}
	for i := range 1000 {
		metadata[fmt.Sprintf("%d%s", i, long[:5000])] = long[:5000]
	}
	e := AuditEntry{Tool: long, CallerName: long, Error: long, Metadata: metadata, ChildEvents: make([]AuditEntry, 5000)}.bounded()
	got, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 1<<20 {
		t.Errorf("the entry has %d bytes", len(got))
	}
	// A signed approval is worth nothing without the whole of its statement.
	statement := strings.Repeat("tool\n", 100_000)
	signed := AuditEntry{Metadata: map[string]string{"statement": statement, "huge": strings.Repeat("x", 2<<20)}}.bounded()
	if signed.Metadata["statement"] != statement || len(signed.Metadata["huge"]) > maxEntryMetadataValue+100 {
		t.Errorf("metadata: statement of %d bytes, huge value of %d bytes", len(signed.Metadata["statement"]), len(signed.Metadata["huge"]))
	}
	short := AuditEntry{Tool: lossyTool, CallerID: "https://example.com/" + strings.Repeat("p", 2000), Error: "e", Metadata: map[string]string{"k": "v"}}
	if b := short.bounded(); b.CallerID != short.CallerID || b.Tool != lossyTool || b.Error != "e" || b.Metadata["k"] != "v" {
		t.Errorf("a normal entry was changed: %+v", b)
	}
}
