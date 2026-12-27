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

// Package ownrequest is for the HTTP requests that ToolMesh sends on its own
// behalf, such as the telemetry and the check for a new release. They go to a
// fixed address, nobody waits for the answer, and what becomes of them is
// only seen in the log. The package gives them a transport and an error text
// that keep what a proxy or a server sent out of there.
package ownrequest

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"syscall"
	"time"
)

// setupTimeout bounds the dial and the TLS handshake of a connection, and how
// long one stays that was ready too late. net/http goes on with the setup
// after the request that wanted the connection has given up, so that a peer
// that never answers would hold it open.
const setupTimeout = 10 * time.Second

// NewTransport returns a transport for requests that are hours apart. It
// keeps no connection for the next one. On a kept one, net/http also writes
// what the server sends after its answer into the log. What a server sends
// before it has the request can still get there, quoted, because net/http has
// no setting against it.
func NewTransport() *http.Transport {
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: setupTimeout}).DialContext,
		TLSHandshakeTimeout: setupTimeout,
		ForceAttemptHTTP2:   true, // off by default with a dialer of one's own
		DisableKeepAlives:   true,
		IdleConnTimeout:     setupTimeout, // an HTTP/2 connection that no request took stays otherwise
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
			if res.StatusCode != http.StatusOK {
				return proxyRefusal(res.StatusCode)
			}
			return nil
		},
	}
}

// proxyRefusal is the status a proxy refuses a connection with.
type proxyRefusal int

// Error implements error.
func (r proxyRefusal) Error() string {
	return "the proxy refuses the connection, HTTP status " + strconv.Itoa(int(r))
}

// Failure says in words of its own why a request got no answer. err is the
// error of a client that uses NewTransport and gives up after timeout. Its
// text can hold what a proxy or a server sent, such as the reason a proxy
// gives for a refusal, of any length.
func Failure(err error, timeout time.Duration) error {
	var refusal proxyRefusal
	if errors.As(err, &refusal) {
		return refusal
	}
	reason := connectionFailure(err, timeout)
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "proxyconnect" {
		return fmt.Errorf("connection to the proxy: %w", reason)
	}
	return reason
}

// connectionFailure is Failure without a word about who was asked. The name
// lookup comes before the timeout: it can time out too, before the client
// does.
func connectionFailure(err error, timeout time.Duration) error {
	var (
		name        *net.DNSError
		timedOut    net.Error
		certificate *tls.CertificateVerificationError
		system      syscall.Errno
	)
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled // ToolMesh shuts down
	case errors.As(err, &name):
		return errors.New("a host name could not be resolved")
	case errors.As(err, &timedOut) && timedOut.Timeout():
		return fmt.Errorf("no answer within %s", timeout)
	case errors.As(err, &certificate):
		return errors.New("the TLS certificate is not accepted")
	case errors.As(err, &system):
		return system // a text of the operating system
	}
	return errors.New("the connection failed")
}
