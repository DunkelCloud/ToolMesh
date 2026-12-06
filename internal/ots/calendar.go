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

package ots

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxResponseSize is the largest calendar answer read. Answers are a few
// kilobytes; the reference client reads at most 10,000 bytes.
const maxResponseSize = 64 << 10

// acceptHeader is the media type calendars answer with.
const acceptHeader = "application/vnd.opentimestamps.v1"

// Client talks to OpenTimestamps calendars and to an Esplora API. It does
// not follow redirects: a calendar answers at the address it was given or
// not at all.
type Client struct {
	http      *http.Client
	userAgent string
}

// NewClient returns a client whose requests time out after timeout and
// carry userAgent.
func NewClient(timeout time.Duration, userAgent string) *Client {
	return &Client{
		http: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		userAgent: userAgent,
	}
}

// Submit sends digest to the calendar at base and returns the proof the
// calendar gives for it: it starts at digest and ends in the calendar's
// pending attestation.
func (c *Client) Submit(ctx context.Context, base string, digest []byte) (*Timestamp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/digest", bytes.NewReader(digest))
	if err != nil {
		return nil, fmt.Errorf("ots: submit to %s: %w", base, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, status, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("ots: submit to %s: %w", base, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("ots: submit to %s: status %d", base, status)
	}
	t, err := Parse(body, digest)
	if err != nil {
		return nil, fmt.Errorf("ots: answer of %s: %w", base, err)
	}
	return t, nil
}

// ErrNotYet is returned by Upgrade while a calendar has nothing beyond its
// promise for a commitment.
var ErrNotYet = errors.New("ots: the calendar has no further proof yet")

// Upgrade asks the calendar at base for the proof of commitment, the
// message its pending attestation is at. It returns ErrNotYet while the
// calendar has none.
func (c *Client) Upgrade(ctx context.Context, base string, commitment []byte) (*Timestamp, error) {
	u := strings.TrimRight(base, "/") + "/timestamp/" + hex.EncodeToString(commitment)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("ots: upgrade at %s: %w", base, err)
	}
	body, status, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("ots: upgrade at %s: %w", base, err)
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrNotYet
	default:
		return nil, fmt.Errorf("ots: upgrade at %s: status %d", base, status)
	}
	t, err := Parse(body, commitment)
	if err != nil {
		return nil, fmt.Errorf("ots: answer of %s: %w", base, err)
	}
	return t, nil
}

// do sends the request and reads at most maxResponseSize bytes of the
// answer.
func (c *Client) do(req *http.Request) (body []byte, status int, err error) {
	req.Header.Set("Accept", acceptHeader)
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	resp, err := c.http.Do(req) //nolint:gosec // the URL is a configured calendar or Esplora server
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > maxResponseSize {
		return nil, 0, fmt.Errorf("answer larger than %d bytes", maxResponseSize)
	}
	return body, resp.StatusCode, nil
}
