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

// Package updatecheck asks GitHub for the latest release of ToolMesh and
// tells the operator when it is newer than the one that runs. It only
// reports: ToolMesh does not update itself.
//
// The request carries nothing about the installation, not even the version
// that runs. GitHub sees the address it comes from, as with any request.
package updatecheck

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"syscall"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/version"
)

const (
	// Setting is the variable that turns the check off.
	Setting = "TOOLMESH_UPDATE_CHECK"

	// latestURL answers with the latest release that is neither a draft nor
	// a prerelease, and releaseURL plus a tag is the page of a release.
	latestURL  = "https://api.github.com/repos/DunkelCloud/ToolMesh/releases/latest"
	releaseURL = "https://github.com/DunkelCloud/ToolMesh/releases/tag/"

	// interval is the time between two checks of a running server.
	interval = 24 * time.Hour
	// timeout bounds one check.
	timeout = 10 * time.Second
	// maxAnswer bounds the answer that is read. It holds the release notes.
	maxAnswer = 1 << 20
	// maxRedirects is how many redirects one check follows.
	maxRedirects = 3

	// startDelayMin and startDelayMax bound the random delay of the first
	// check. It lets the start settle and keeps installations that restart
	// together from asking at the same moment.
	startDelayMin = 1 * time.Minute
	startDelayMax = 5 * time.Minute
)

// ErrNoRelease is the error of a check in a build that is no release, such
// as an image built from the main branch. Its version cannot be compared, so
// no request is sent.
var ErrNoRelease = errors.New("this build is no release")

// Result is what a check found out.
type Result struct {
	// Latest is the tag of the latest release, such as v0.8.0, and URL the
	// page with its release notes.
	Latest string
	URL    string
	// Newer says that the latest release is newer than the running one.
	Newer bool
}

// Gauge shows the result of the latest check that got an answer.
type Gauge interface {
	SetUpdateAvailable(available bool)
}

// Checker compares a version of ToolMesh with the latest release.
type Checker struct {
	current    string
	client     *http.Client
	startDelay func() time.Duration
}

// New returns a Checker for the version that runs.
func New(current string) *Checker {
	return &Checker{
		current:    current,
		client:     &http.Client{Timeout: timeout, CheckRedirect: stayOnHost, Transport: newTransport()},
		startDelay: randomStartDelay,
	}
}

// newTransport returns the transport of the check. It keeps no connection
// for a request that comes a day later. On a kept one, net/http also writes
// what the server sends after its answer into the log.
func newTransport() *http.Transport {
	return &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DisableKeepAlives: true,
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
			if res.StatusCode != http.StatusOK {
				return proxyRefusal(res.StatusCode)
			}
			return nil
		},
	}
}

// proxyRefusal is the status a proxy refuses the connection to GitHub with.
type proxyRefusal int

// Error implements error.
func (r proxyRefusal) Error() string {
	return "the proxy refuses the connection, HTTP status " + strconv.Itoa(int(r))
}

// stayOnHost follows a redirect only to the host that was asked, and only over
// https. GitHub redirects there when a repository has been renamed. Any other
// redirect counts as an answer without a release.
func stayOnHost(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
		return http.ErrUseLastResponse
	}
	return nil
}

// randomStartDelay returns a random delay between startDelayMin (inclusive)
// and startDelayMax (exclusive).
func randomStartDelay() time.Duration {
	return startDelayMin + rand.N(startDelayMax-startDelayMin) //nolint:gosec // G404: spreads requests over time, nothing secret depends on it
}

// Check asks GitHub once. It returns ErrNoRelease, without a request, when
// the running build is no release. Neither the result nor the error repeats
// text that came over the network.
func (c *Checker) Check(ctx context.Context) (Result, error) {
	current, ok := version.Parse(c.current)
	if !ok {
		return Result{}, ErrNoRelease
	}
	tag, err := c.latestTag(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("ask GitHub for the latest release: %w", err)
	}
	latest, ok := version.Parse(tag)
	if !ok {
		return Result{}, errors.New("the tag of the latest release on GitHub is no version")
	}
	// Written anew from its numbers, so that its length is bounded too.
	tag = fmt.Sprintf("v%d.%d.%d", latest[0], latest[1], latest[2])
	return Result{Latest: tag, URL: releaseURL + tag, Newer: latest.Compare(current) > 0}, nil
}

// latestTag returns what the answer gives as the tag of the latest release.
func (c *Checker) latestTag(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, http.NoBody)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	// GitHub wants to know the program. The version stays out of it.
	req.Header.Set("User-Agent", "ToolMesh")

	resp, err := c.client.Do(req)
	if err != nil {
		return "", failure(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	var release struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&release); err != nil {
		return "", errors.New("the answer cannot be read")
	}
	return release.TagName, nil
}

// failure says in words of its own why a request got no answer. The text of
// err can hold what a proxy or a server sent, such as the reason a proxy
// gives for a refusal, of any length.
func failure(err error) error {
	var refusal proxyRefusal
	if errors.As(err, &refusal) {
		return refusal
	}
	reason := connectionFailure(err)
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "proxyconnect" {
		return fmt.Errorf("connection to the proxy: %w", reason)
	}
	return reason
}

// connectionFailure is failure without a word about who was asked. The name
// lookup comes first: it can time out too, before the check does.
func connectionFailure(err error) error {
	var (
		name        *net.DNSError
		timedOut    net.Error
		certificate *tls.CertificateVerificationError
		system      syscall.Errno
	)
	switch {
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

// Run checks a few minutes after the start and then once a day, until ctx is
// canceled. Every check that finds a newer release logs a warning, so that
// the line is also among the latest ones of a server that has run for weeks.
// gauge keeps the last result when a check gets no answer.
func (c *Checker) Run(ctx context.Context, gauge Gauge, logger *slog.Logger) {
	if _, ok := version.Parse(c.current); !ok {
		logger.InfoContext(ctx, "update check: this build is no release, so new releases are not reported", "version", c.current)
		return
	}
	next := time.NewTimer(c.startDelay())
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
			c.report(ctx, gauge, logger)
			next.Reset(interval)
		}
	}
}

// report runs one check and reports what it found.
func (c *Checker) report(ctx context.Context, gauge Gauge, logger *slog.Logger) {
	res, err := c.Check(ctx)
	if ctx.Err() != nil {
		return // the server is shutting down
	}
	if err != nil {
		logger.InfoContext(ctx, "update check: the latest release of ToolMesh is not known; the next check is in 24 hours, "+Setting+"=false turns it off", "error", err)
		return
	}
	gauge.SetUpdateAvailable(res.Newer)
	if !res.Newer {
		logger.DebugContext(ctx, "update check: no newer release", "version", c.current, "latest", res.Latest)
		return
	}
	logger.WarnContext(ctx, "a newer release of ToolMesh is available", "version", c.current, "latest", res.Latest, "releaseNotes", res.URL)
}
