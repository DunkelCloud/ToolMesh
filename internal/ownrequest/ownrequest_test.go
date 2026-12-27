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

package ownrequest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Nothing that a server or a proxy sends reaches the text, which is logged.
func TestFailure(t *testing.T) {
	const (
		sent   = "run-this-command"
		opDial = "dial"
	)
	proxied := func(err error) error { return &net.OpError{Op: "proxyconnect", Err: err} }
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"connection refused", &net.OpError{Op: opDial, Err: syscall.ECONNREFUSED}, syscall.ECONNREFUSED.Error()},
		{"unknown host", &net.OpError{Op: opDial, Err: &net.DNSError{Err: "no such host", Name: sent}}, "a host name could not be resolved"},
		{"a name server that does not answer", &net.DNSError{Name: sent, IsTimeout: true}, "a host name could not be resolved"},
		{"timeout", context.DeadlineExceeded, "no answer within 7s"},
		{"shutdown", context.Canceled, "context canceled"},
		{"shutdown while a name is looked up", &net.OpError{Op: opDial, Err: errors.Join(&net.DNSError{Name: sent}, context.Canceled)}, "context canceled"},
		{"foreign certificate", &tls.CertificateVerificationError{Err: x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{sent}}, Host: sent}}, "the TLS certificate is not accepted"},
		{"a proxy that does not run", proxied(&net.OpError{Op: opDial, Err: syscall.ECONNREFUSED}), "connection to the proxy: " + syscall.ECONNREFUSED.Error()},
		{"the reason a proxy gives", proxied(errors.New(sent)), "connection to the proxy: the connection failed"},
		{"the status of a proxy", proxyRefusal(http.StatusForbidden), "the proxy refuses the connection, HTTP status 403"},
		{"anything else", fmt.Errorf("malformed HTTP response %q", sent), "the connection failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// As http.Client returns it.
			got := Failure(&url.Error{Op: "Get", URL: "https://example.com/" + sent, Err: tt.err}, 7*time.Second)
			if got == nil || got.Error() != tt.want {
				t.Errorf("Failure() = %v, want %s", got, tt.want)
			}
		})
	}
}

// A proxy that refuses is named with its status and without its words.
func TestNewTransport_ProxyRefuses(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "run-this-command", http.StatusProxyAuthRequired)
	}))
	defer proxy.Close()
	address, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := NewTransport()
	transport.Proxy = http.ProxyURL(address)
	client := &http.Client{Transport: transport, Timeout: time.Minute}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the request got through")
	}
	if got := Failure(err, client.Timeout).Error(); !strings.HasSuffix(got, "HTTP status 407") || strings.Contains(got, "run-this") {
		t.Errorf("Failure() = %s, want only the status of the proxy", got)
	}
}

// A peer that takes the connection and then says nothing does not keep it.
// The settings are checked too, because what is missing among them shows
// nowhere else: without Proxy, nothing behind a proxy gets out.
func TestNewTransport_EndsASetupWithoutAnAnswer(t *testing.T) {
	transport := NewTransport()
	if transport.Proxy == nil || transport.TLSHandshakeTimeout != setupTimeout || transport.IdleConnTimeout != setupTimeout || !transport.ForceAttemptHTTP2 || !transport.DisableKeepAlives {
		t.Errorf("transport = %+v", transport)
	}

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	ended := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			ended <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_, err = io.Copy(io.Discard, conn) // until the client closes it
		ended <- err
	}()

	transport.Proxy = nil
	transport.TLSHandshakeTimeout = 200 * time.Millisecond
	client := &http.Client{Transport: transport, Timeout: 50 * time.Millisecond}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+listener.Addr().String(), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the request got an answer")
	}
	if got := Failure(err, client.Timeout).Error(); got != "no answer within 50ms" {
		t.Errorf("Failure() = %s", got)
	}
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		t.Error("the connection is still open")
	}
}
