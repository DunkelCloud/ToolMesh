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
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestShutdownServer pins that a call in flight ends before the process does:
// by itself within the grace, or canceled after it, with the time to record
// what it did.
func TestShutdownServer(t *testing.T) {
	for name, tc := range map[string]struct {
		call, grace time.Duration
		canceled    bool
	}{
		"ends in time": {call: 50 * time.Millisecond, grace: 20 * time.Second},
		"is canceled":  {call: time.Minute, grace: 50 * time.Millisecond, canceled: true},
	} {
		t.Run(name, func(t *testing.T) {
			started, recorded := make(chan struct{}), make(chan bool, 1)
			srv := &http.Server{ReadHeaderTimeout: time.Minute, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(started)
				select {
				case <-time.After(tc.call):
					recorded <- false
				case <-r.Context().Done():
					time.Sleep(50 * time.Millisecond) // the audit entry
					recorded <- true
				}
			})}
			cancelAll := cancelRequests(srv)
			defer cancelAll()
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = srv.Serve(ln) }()
			go func() {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String(), http.NoBody)
				if err != nil {
					t.Error(err)
					return
				}
				if resp, err := http.DefaultClient.Do(req); err == nil {
					_ = resp.Body.Close()
				}
			}()
			<-started
			shutdownServer(srv, cancelAll, tc.grace, 20*time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
			select {
			case canceled := <-recorded:
				if canceled != tc.canceled {
					t.Errorf("canceled = %v, want %v", canceled, tc.canceled)
				}
			default:
				t.Error("the shutdown did not wait for the call")
			}
		})
	}
}
