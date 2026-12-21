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

package backend

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateBaseURL_Rejects(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantSub string
	}{
		{hostnameLocalhost, "http://localhost/api", "private hostname"},
		{hostnameGoogleMetadata, "http://metadata.google.internal/", "private hostname"},
		{"loopback_ipv4", "http://127.0.0.1/", testPrivateLoopback},
		{"loopback_ipv6", "http://[::1]/", testPrivateLoopback},
		{"private_10", "http://10.0.0.1/", testPrivateLoopback},
		{"aws_metadata", "http://169.254.169.254/", testPrivateLoopback},
		{"cgnat", "http://100.64.0.1/", testPrivateLoopback},
		{"benchmarking", "http://198.18.0.1/", testPrivateLoopback},
		{"nat64_loopback", "http://[64:ff9b::7f00:1]/", testPrivateLoopback},
		{"this_network", "http://0.0.0.1/", testPrivateLoopback},
		{"invalid_scheme", "ftp://example.com/", "scheme"},
		{"no_hostname", "http:///foo", "hostname"},
		{"dns_failure", "http://this-host-does-not-exist.invalid/", "DNS resolution"},
		{"parse_error", "://not a url", "invalid base_url"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateBaseURL(tt.url)
			if err == nil {
				t.Fatalf("expected error for %q", tt.url)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("error %q does not contain %q", err.Error(), tt.wantSub)
			}
		})
	}
}

func TestIsPrivateIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"192.168.1.1", true},
		{"172.16.0.1", true},
		{"169.254.0.1", true},
		{"169.254.169.254", true},
		{"::1", true},
		{"fe80::1", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"0.1.2.3", true},
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"100.128.0.1", false},
		{"198.18.0.1", true},
		{"198.19.255.255", true},
		{"192.0.0.8", true},
		{"224.0.0.251", true},
		{"255.255.255.255", true},
		{"64:ff9b::a00:1", true},     // NAT64 of 10.0.0.1
		{"64:ff9b::7f00:1", true},    // NAT64 of 127.0.0.1
		{"64:ff9b::a9fe:a9fe", true}, // NAT64 of 169.254.169.254
		{"64:ff9b::808:808", false},  // NAT64 of 8.8.8.8
		{"64:ff9b:1::a00:1", true},   // local-use NAT64 prefix
		{"2002:0a00:0001::1", true},  // 6to4 of 10.0.0.1
		{"2002:0808:0808::1", false}, // 6to4 of 8.8.8.8
		{"fc00::1", true},
		{"ff02::1", true},
		{"2001:db8::1", true},
		{"2606:4700:4700::1111", false},
		{"::10.0.0.1", true},  // IPv4-compatible
		{"::127.0.0.1", true}, // IPv4-compatible
		{"::8.8.8.8", true},   // IPv4-compatible, never a valid destination
		{"fec0::1", true},     // site-local
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			if got := IsPrivateIP(net.ParseIP(tt.ip)); got != tt.want {
				t.Errorf("IsPrivateIP(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestSSRFSafeTransport_AllowPrivate(t *testing.T) {
	// With allowPrivate=true, transport skips IP validation and dials directly.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := SSRFSafeTransport(5*time.Second, true, false)
	client := &http.Client{Transport: tr}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

// TestSSRFSafeTransport_AgreesOnHybridKeyExchange pins that the transport of
// the backends keeps Go's default key exchanges: with a server that offers
// it, TLS agrees on the hybrid post-quantum X25519MLKEM768. Setting curve
// preferences, or a go line in go.mod before 1.24, would lose it.
func TestSSRFSafeTransport_AgreesOnHybridKeyExchange(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// The test server's certificate is self-signed, hence tlsSkipVerify.
	client := &http.Client{Transport: SSRFSafeTransport(5*time.Second, true, true)}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.TLS == nil {
		t.Fatal("no TLS connection state")
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange = %v, want %v", resp.TLS.CurveID, tls.X25519MLKEM768)
	}
}

func TestSSRFSafeTransport_RejectsPrivateIP(t *testing.T) {
	// Dial 127.0.0.1 directly — the transport must refuse.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := SSRFSafeTransport(5*time.Second, false, false)
	client := &http.Client{Transport: tr}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected SSRF refusal for private IP, got nil")
	}
	if !strings.Contains(err.Error(), "private") && !strings.Contains(err.Error(), "reserved") {
		t.Errorf("error %q should mention private/reserved", err.Error())
	}
}

func TestRedirectChecker(t *testing.T) {
	// Build fake via chain — we don't actually need real requests.
	mkReq := func(host string) *http.Request {
		r, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+host+"/", nil)
		return r
	}

	t.Run("too many redirects", func(t *testing.T) {
		checker := newRedirectChecker(false)
		via := make([]*http.Request, 10)
		for i := range via {
			via[i] = mkReq("example.com")
		}
		if err := checker(mkReq("example.com"), via); err == nil {
			t.Error("expected error on >=10 redirects")
		}
	})

	t.Run("allowPrivate permits loopback", func(t *testing.T) {
		checker := newRedirectChecker(true)
		if err := checker(mkReq("127.0.0.1"), nil); err != nil {
			t.Errorf("with allowPrivate, expected nil, got %v", err)
		}
	})

	t.Run("strict rejects localhost", func(t *testing.T) {
		checker := newRedirectChecker(false)
		if err := checker(mkReq(hostnameLocalhost), nil); err == nil {
			t.Error("expected rejection for localhost")
		}
	})

	t.Run("strict rejects metadata", func(t *testing.T) {
		checker := newRedirectChecker(false)
		if err := checker(mkReq(hostnameGoogleMetadata), nil); err == nil {
			t.Error("expected rejection for metadata")
		}
	})

	t.Run("strict rejects dns failure", func(t *testing.T) {
		checker := newRedirectChecker(false)
		if err := checker(mkReq("this-does-not-exist.invalid"), nil); err == nil {
			t.Error("expected rejection for DNS failure")
		}
	})

	t.Run("empty hostname passes", func(t *testing.T) {
		checker := newRedirectChecker(false)
		r, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com/", nil)
		r.URL.Host = ""
		if err := checker(r, nil); err != nil {
			t.Errorf("empty hostname: expected nil, got %v", err)
		}
	})
}
