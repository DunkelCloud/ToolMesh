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

package main

import (
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/redis/go-redis/v9"

	"github.com/DunkelCloud/ToolMesh/internal/config"
)

// TestNewGrantStore pins where grants are kept: a Redis the operator named is
// waited for, and only a ToolMesh without one keeps them in process memory.
func TestNewGrantStore(t *testing.T) {
	const url, awaited = "redis://keydb.example:6379/0", "*grants.AwaitedStore"
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = client.Close() })
	for _, tc := range []struct {
		name, env            string
		secret               bool
		connected, unreached *redis.Client
		want                 string
	}{
		{"connected", url, false, client, nil, "*grants.RedisStore"},
		{"named, not reached", url, false, nil, client, awaited},
		{"named by the credential store, not reached", "", true, nil, client, awaited},
		{"a URL that cannot be read", "keydb:6379", false, nil, nil, awaited},
		{"not named", "", false, nil, client, "*grants.MemoryStore"},
		{"none", "none", false, nil, nil, "*grants.MemoryStore"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("REDIS_URL", tc.env)
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if tc.secret {
				cfg.ApplySecrets(func(key string) (string, bool) { return url, key == "REDIS_URL" })
			}
			store, name := newGrantStore(t.Context(), cfg, tc.connected, tc.unreached, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if got := fmt.Sprintf("%T", store); got != tc.want || name == "" {
				t.Errorf("store = %s (%q), want %s", got, name, tc.want)
			}
		})
	}
}
