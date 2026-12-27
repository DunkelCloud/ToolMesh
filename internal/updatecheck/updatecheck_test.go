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

package updatecheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/ownrequest"
)

const (
	testRunning = "v0.8.0"
	testNewer   = "v0.9.0"
)

// github stands in for GitHub: it answers every request with status and body
// or fails with err, and notes the requests and when they came.
type github struct {
	status   int
	location string // of a redirect
	body     string
	err      error

	requests []*http.Request
	times    []time.Time
	open     int // answers whose body has not been closed
}

// answerBody is the body of an answer that notes when it is closed.
type answerBody struct {
	io.Reader
	g *github
}

// Close implements io.Closer.
func (b answerBody) Close() error {
	b.g.open--
	return nil
}

// RoundTrip implements http.RoundTripper.
func (g *github) RoundTrip(req *http.Request) (*http.Response, error) {
	g.requests = append(g.requests, req)
	g.times = append(g.times, time.Now())
	if g.err != nil {
		return nil, g.err
	}
	header := http.Header{}
	if g.location != "" {
		header.Set("Location", g.location)
	}
	g.open++
	return &http.Response{
		StatusCode: g.status,
		Header:     header,
		Body:       answerBody{strings.NewReader(g.body), g},
		Request:    req,
	}, nil
}

// released returns a GitHub whose latest release has the tag.
func released(tag string) *github {
	return &github{status: http.StatusOK, body: `{"html_url": "https://example.com/", "tag_name": "` + tag + `", "body": "notes"}`}
}

// newChecker returns a Checker for a version that asks g.
func newChecker(current string, g *github) *Checker {
	c := New(current)
	c.client.Transport = g
	return c
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name            string
		current, latest string
		want            bool
	}{
		{"a newer minor release", testRunning, testNewer, true},
		{"a newer patch release", testRunning, "v0.8.1", true},
		{"two digits are more than one", testRunning, "v0.10.0", true},
		{"the running release", testRunning, testRunning, false},
		{"a build without the v", "0.8.0", testRunning, false},
		{"the running release is not published yet", testNewer, testRunning, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := newChecker(tt.current, released(tt.latest)).Check(t.Context())
			want := Result{Latest: tt.latest, URL: "https://github.com/DunkelCloud/ToolMesh/releases/tag/" + tt.latest, Newer: tt.want}
			if err != nil || got != want {
				t.Errorf("Check() = %+v, %v, want %+v", got, err, want)
			}
		})
	}
}

// Digits are no bound for the length of a tag: leading zeros count for
// nothing.
func TestCheck_WritesTheTagAnew(t *testing.T) {
	got, err := newChecker(testRunning, released(" v"+strings.Repeat("0", 1000)+".09.0 ")).Check(t.Context())
	want := Result{Latest: testNewer, URL: releaseURL + testNewer, Newer: true}
	if err != nil || got != want {
		t.Errorf("Check() = %+v, %v, want %+v", got, err, want)
	}
}

// The request tells GitHub nothing about the installation.
func TestCheck_RequestSaysNothingAboutTheInstallation(t *testing.T) {
	g := released(testNewer)
	if _, err := newChecker(testRunning, g).Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(g.requests) != 1 {
		t.Fatalf("%d requests, want 1", len(g.requests))
	}
	req := g.requests[0]
	if got := req.Method + " " + req.URL.String(); got != "GET "+latestURL {
		t.Errorf("request = %s", got)
	}
	want := http.Header{"Accept": {"application/vnd.github+json"}, "User-Agent": {"ToolMesh"}}
	if len(req.Header) != len(want) {
		t.Errorf("header = %v, want %v", req.Header, want)
	}
	for name, values := range want {
		if !slices.Equal(req.Header[name], values) {
			t.Errorf("header %s = %q, want %q", name, req.Header[name], values)
		}
	}
}

// Nothing that a server or a proxy sends reaches the error, which is logged.
func TestCheck_Errors(t *testing.T) {
	const (
		noVersion = "is no version"
		noAnswer  = "the answer cannot be read"
		sent      = "run-this-command"
		opDial    = "dial"
	)
	tests := []struct {
		name string
		g    *github
		want string
	}{
		{"connection refused", &github{err: &net.OpError{Op: opDial, Err: syscall.ECONNREFUSED}}, syscall.ECONNREFUSED.Error()},
		{"unknown host", &github{err: &net.OpError{Op: opDial, Err: &net.DNSError{Err: "no such host", Name: "proxy.example.com"}}}, "a host name could not be resolved"},
		{"a name server that does not answer", &github{err: &net.OpError{Op: opDial, Err: &net.DNSError{Err: "i/o timeout", Name: "api.github.com", IsTimeout: true}}}, "a host name could not be resolved"},
		{"a proxy that does not run", &github{err: &net.OpError{Op: "proxyconnect", Err: &net.OpError{Op: opDial, Err: syscall.ECONNREFUSED}}}, "connection to the proxy: " + syscall.ECONNREFUSED.Error()},
		{"timeout", &github{err: context.DeadlineExceeded}, "no answer within 10s"},
		{"foreign certificate", &github{err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}}, "the TLS certificate is not accepted"},
		{"the reason a proxy gives", &github{err: &net.OpError{Op: "proxyconnect", Err: errors.New(sent)}}, "connection to the proxy: the connection failed"},
		{"too many requests from this address", &github{status: http.StatusForbidden, body: `{"tag_name": "v0.9.0"}`}, "HTTP status 403"},
		{"an answer that is no JSON", &github{status: http.StatusOK, body: sent}, noAnswer},
		{"an answer that does not end", &github{status: http.StatusOK, body: `{"body": "` + strings.Repeat("x", 2*maxAnswer) + `", "tag_name": "v0.9.0"}`}, noAnswer},
		{"an answer without a tag", &github{status: http.StatusOK, body: "{}"}, noVersion},
		{"a tag that is no version", released(sent), noVersion},
		{"a prerelease", released("v0.9.0-rc1"), noVersion},
		{"a tag with a path", released("v0.9.0/../../../../" + sent), noVersion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := newChecker(testRunning, tt.g).Check(t.Context())
			if err == nil || !strings.HasSuffix(err.Error(), tt.want) || got != (Result{}) {
				t.Fatalf("Check() = %+v, %v, want an error with %q", got, err, tt.want)
			}
			if strings.Contains(err.Error(), sent) || strings.Contains(err.Error(), "example.com") {
				t.Errorf("the error repeats text from the network: %v", err)
			}
			if tt.g.open != 0 {
				t.Errorf("%d answers are not closed", tt.g.open)
			}
		})
	}
}

// A proxy that refuses is named, with its status and without its words, and
// is asked on a connection that ends with the request.
func TestCheck_ProxyRefuses(t *testing.T) {
	var asked []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.Host)
		http.Error(w, "run-this-command", http.StatusProxyAuthRequired)
	}))
	defer proxy.Close()
	address, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := New(testRunning)
	transport := ownrequest.NewTransport()
	transport.Proxy = http.ProxyURL(address)
	c.client.Transport = transport

	_, err = c.Check(t.Context())
	if want := "ask GitHub for the latest release: the proxy refuses the connection, HTTP status 407"; err == nil || err.Error() != want {
		t.Errorf("Check() = %v, want %s", err, want)
	}
	if !slices.Equal(asked, []string{"CONNECT api.github.com:443"}) {
		t.Errorf("the proxy was asked %q", asked)
	}
}

// The connection is not kept: net/http logs what arrives on an idle one.
func TestCheck_KeepsNoConnection(t *testing.T) {
	var kept []bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kept = append(kept, !r.Close)
		_, _ = io.WriteString(w, `{"tag_name": "`+testNewer+`"}`)
	}))
	defer server.Close()
	c := New(testRunning)
	transport, ok := c.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T", c.client.Transport)
	}
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(server.Certificate())
	transport.TLSClientConfig = &tls.Config{RootCAs: trusted, ServerName: "example.com", MinVersion: tls.VersionTLS12}

	if got, err := c.Check(t.Context()); err != nil || !got.Newer {
		t.Fatalf("Check() = %+v, %v, want the newer release", got, err)
	}
	if !slices.Equal(kept, []bool{false}) {
		t.Errorf("connection kept after each request = %v, want one that is not", kept)
	}
}

// A redirect is followed on the host that was asked, as after a rename of
// the repository, and nowhere else.
func TestCheck_Redirects(t *testing.T) {
	for _, tc := range []struct {
		location string
		requests int
	}{
		{"https://api.github.com/repositories/1/releases/latest", 1 + maxRedirects},
		{"http://api.github.com/repositories/1/releases/latest", 1},
		{"https://api.github.com.example.com/", 1},
		{"https://api.github.com:8443/", 1},
		{"http://169.254.169.254/latest/", 1},
	} {
		g := &github{status: http.StatusFound, location: tc.location}
		_, err := newChecker(testRunning, g).Check(t.Context())
		if err == nil || !strings.HasSuffix(err.Error(), "HTTP status 302") {
			t.Errorf("redirect to %s: %v, want the status as the error", tc.location, err)
		}
		if len(g.requests) != tc.requests || g.open != 0 {
			t.Errorf("redirect to %s: %d requests, want %d, and %d answers not closed", tc.location, len(g.requests), tc.requests, g.open)
		}
	}
}

// A build that is no release has no version to compare, so it asks nobody.
func TestCheck_NoRelease(t *testing.T) {
	for _, current := range []string{"dev", "main", "214/merge", "v0.8.0-3-gcddefea", "v0.8.0-dirty"} {
		g := released(testNewer)
		if _, err := newChecker(current, g).Check(t.Context()); !errors.Is(err, ErrNoRelease) {
			t.Errorf("Check() of version %q = %v, want ErrNoRelease", current, err)
		}
		if len(g.requests) != 0 {
			t.Errorf("version %q sent %d requests, want none", current, len(g.requests))
		}
	}
}

// gauge notes the values it is set to.
type gauge []bool

// SetUpdateAvailable implements Gauge.
func (g *gauge) SetUpdateAvailable(available bool) { *g = append(*g, available) }

// run runs c for d and returns the lines of its log and the values of the
// gauge. It has to be called in a synctest bubble.
func run(t *testing.T, c *Checker, d time.Duration) (lines []string, values gauge) {
	t.Helper()
	var log bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx, &values, slog.New(slog.NewTextHandler(&log, nil)))
	}()
	time.Sleep(d)
	synctest.Wait()
	cancel()
	<-done
	return slices.Collect(strings.Lines(log.String())), values
}

func TestRun_ReportsANewerReleaseEveryDay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const day = 24 * time.Hour // the log and the documentation say so
		start := time.Now()
		g := released(testNewer)
		lines, values := run(t, newChecker(testRunning, g), 2*day+startDelayMax)

		if len(g.times) != 3 {
			t.Fatalf("%d checks in two days, want 3", len(g.times))
		}
		if first := g.times[0].Sub(start); first < startDelayMin || first >= startDelayMax {
			t.Errorf("first check after %s, want one to five minutes", first)
		}
		for i := 1; i < len(g.times); i++ {
			if d := g.times[i].Sub(g.times[i-1]); d != day {
				t.Errorf("check %d came %s after the one before, want %s", i+1, d, day)
			}
		}
		if len(lines) != 3 {
			t.Fatalf("log = %q, want a line per check", lines)
		}
		for _, line := range lines {
			for _, want := range []string{"level=WARN", "version=" + testRunning, "latest=" + testNewer, "releaseNotes=" + releaseURL + testNewer} {
				if !strings.Contains(line, want) {
					t.Errorf("line %q does not contain %q", line, want)
				}
			}
		}
		if !slices.Equal(values, gauge{true, true, true}) {
			t.Errorf("gauge = %v, want true after every check", values)
		}
	})
}

func TestRun_SaysNothingWhenUpToDate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines, values := run(t, newChecker(testRunning, released(testRunning)), startDelayMax)
		if len(lines) != 0 {
			t.Errorf("log = %q, want nothing", lines)
		}
		if !slices.Equal(values, gauge{false}) {
			t.Errorf("gauge = %v, want false", values)
		}
	})
}

// A check without an answer ends after its timeout and says so, because
// silence would read as "up to date". It leaves the gauge alone, and the next
// one comes a day later all the same.
func TestRun_GoesOnAfterACheckWithoutAnAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(testRunning)
		c.client.Transport = hanging{}
		lines, values := run(t, c, interval+startDelayMax+2*timeout)
		if len(lines) != 2 {
			t.Fatalf("log = %q, want a line for each of 2 checks", lines)
		}
		if !strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], "no answer within 10s") || !strings.Contains(lines[0], Setting+"=false") {
			t.Errorf("line = %q, want the reason and how to turn the check off", lines[0])
		}
		if len(values) != 0 {
			t.Errorf("gauge = %v, want it untouched", values)
		}
	})
}

func TestRun_EndsAtOnceWithoutARelease(t *testing.T) {
	g := released(testNewer)
	var log bytes.Buffer
	var values gauge
	newChecker("main", g).Run(t.Context(), &values, slog.New(slog.NewTextHandler(&log, nil)))
	if len(g.requests) != 0 || len(values) != 0 {
		t.Errorf("%d requests and gauge %v, want none", len(g.requests), values)
	}
	if !strings.Contains(log.String(), "level=INFO") || !strings.Contains(log.String(), "version=main") {
		t.Errorf("log = %q, want a line that names the version", &log)
	}
}

// A shutdown ends a check that waits for its answer, without a line that
// reads like a failure.
func TestRun_ShutdownDuringACheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New(testRunning)
		c.client.Transport = hanging{}
		c.startDelay = func() time.Duration { return time.Second }
		lines, values := run(t, c, 2*time.Second)
		if len(lines) != 0 || len(values) != 0 {
			t.Errorf("log = %q and gauge %v, want nothing", lines, values)
		}
	})
}

// hanging never answers.
type hanging struct{}

// RoundTrip implements http.RoundTripper.
func (hanging) RoundTrip(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}
