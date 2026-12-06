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

package grantanchor

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/grants"
	"github.com/DunkelCloud/ToolMesh/internal/ots"
	"github.com/dop251/goja"
)

// The BIP-322 test vector key and its address (bip-0322/basic-test-vectors.json).
const (
	vecWIF     = "L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k" //nolint:gosec // published test vector key, holds nothing
	vecAddress = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l"
	// otherKey is another key, for signatures by the wrong key.
	otherKey = "0202020202020202020202020202020202020202020202020202020202020202"
	// testKit is the kit the test statements approve, testApprover the
	// approver of the grants service in the integration test.
	testKit      = "ops-admin"
	testApprover = "carla"
)

// t0 is when every test clock starts.
var t0 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

// signer runs the approval page's bip322.js, which the grants package tests
// against the published vectors.
type signer struct {
	t  *testing.T
	vm *goja.Runtime
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "grants", "web", "bip322.js"))
	if err != nil {
		t.Fatal(err)
	}
	vm := goja.New()
	if _, err := vm.RunScript("bip322.js", string(src)); err != nil {
		t.Fatal(err)
	}
	return &signer{t: t, vm: vm}
}

func (s *signer) eval(expr string) string {
	s.t.Helper()
	v, err := s.vm.RunString("(function (B) { return " + expr + "; })(ToolMeshBIP322)")
	if err != nil {
		s.t.Fatalf("%s: %v", expr, err)
	}
	return v.String()
}

func (s *signer) sign(key, msg string) string {
	s.t.Helper()
	return s.eval(fmt.Sprintf("B.signMessage(B.parsePrivateKey(%q), %q)", key, msg))
}

// statement writes a statement as ToolMesh does, for the request id.
func statement(id string) string {
	return "ToolMesh grant approval, version 1\n\n" +
		"I approve the request below with the key of my address.\n\n" +
		"ToolMesh: https://toolmesh.example.com\n" +
		"Request: " + id + "\n" +
		"Nonce: 00112233445566778899aabbccddeeff\n" +
		"Approver: alice\n" +
		"Address: " + vecAddress + "\n\n" +
		"Kit: " + testKit + "\n" +
		"Grants: *:admin\n" +
		"Duration: 30m from the approval\n" +
		"Approve before: 2026-12-05T12:15:00Z\n\n" +
		"User: bob\n" +
		"Connection: claude-code\n" +
		"Reason, as the requester states it: Address: bc1qforged fix the outage\n"
}

// approval returns a signed approval of the request id by the vector key.
func (s *signer) approval(id string) grants.RecordedApproval {
	st := statement(id)
	return grants.RecordedApproval{Statement: st, Signature: s.sign(vecWIF, st), Address: vecAddress, ApprovedAt: t0}
}

// calendar is a fake OpenTimestamps calendar. It promises every digest and,
// once confirm is set, answers for the promises with a Bitcoin attestation
// at the given height.
type calendar struct {
	srv       *httptest.Server
	uri       string // the URI it names in its promises; its own URL when empty
	mu        sync.Mutex
	confirmed bool
	height    uint64
	fail      bool
	// lost is how many of the first submissions the calendar forgets.
	lost     int
	submits  int
	upgrades int
	commits  map[string]int
}

func newCalendar(t *testing.T) *calendar {
	t.Helper()
	c := &calendar{commits: map[string]int{}, height: 900001}
	c.srv = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *calendar) URL() string { return c.srv.URL }

func (c *calendar) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/digest":
		c.submits++
		body, _ := io.ReadAll(r.Body)
		t := ots.New(body)
		n, _ := t.Then(ots.Append([]byte(fmt.Sprintf("nonce-%s-%d", c.srv.URL, c.submits))))
		n, _ = n.Then(ots.SHA256())
		uri := c.uri
		if uri == "" {
			uri = c.srv.URL
		}
		n.Attest(ots.PendingAttestation(uri))
		c.commits[hex.EncodeToString(n.Msg)] = c.submits
		b, _ := t.Bytes()
		_, _ = w.Write(b) //nolint:gosec // G705: a test calendar answering a proof
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/timestamp/"):
		c.upgrades++
		key := strings.TrimPrefix(r.URL.Path, "/timestamp/")
		if sub, ok := c.commits[key]; !c.confirmed || !ok || sub <= c.lost {
			http.NotFound(w, r)
			return
		}
		msg, _ := hex.DecodeString(key)
		t := ots.New(msg)
		n, _ := t.Then(ots.SHA256())
		n.Attest(ots.BitcoinAttestation(c.height))
		b, _ := t.Bytes()
		_, _ = w.Write(b) //nolint:gosec // G705: a test calendar answering a proof
	default:
		http.NotFound(w, r)
	}
}

func (c *calendar) set(f func(c *calendar)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c)
}

func (c *calendar) counts() (submits, upgrades int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.submits, c.upgrades
}

// chain is a header source that makes up a block for every merkle root it
// is told about.
type chain map[uint64]ots.BlockHeader

func (ch chain) HeaderAt(_ context.Context, height uint64) (ots.BlockHeader, error) {
	if h, ok := ch[height]; ok {
		return h, nil
	}
	return ots.BlockHeader{}, fmt.Errorf("no block %d", height)
}

// block returns a header with the merkle root and the time.
func block(root []byte, at time.Time) ots.BlockHeader {
	var h ots.BlockHeader
	copy(h[36:68], root)
	binary.LittleEndian.PutUint32(h[68:72], uint32(at.Unix())) //nolint:gosec // test times fit
	return h
}

// clock is a clock tests move by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// env is an anchorer on a store in a temporary directory with fake
// calendars.
type env struct {
	store *Store
	a     *Anchorer
	clock *clock
	cals  []*calendar
}

func newEnv(t *testing.T, calendars int) *env {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), StoreFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	e := &env{store: store, clock: &clock{t: t0}}
	urls := make([]string, 0, calendars)
	for range calendars {
		c := newCalendar(t)
		e.cals = append(e.cals, c)
		urls = append(urls, c.URL())
	}
	e.a = New(Options{
		Store: store, Calendars: urls, Client: ots.NewClient(5*time.Second, "test"),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	e.a.now = e.clock.now
	return e
}
