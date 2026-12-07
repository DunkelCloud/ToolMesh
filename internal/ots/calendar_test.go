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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClient_SubmitAndUpgrade(t *testing.T) {
	digest := sha256.Sum256([]byte("entry"))
	var commitment []byte
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != acceptHeader || r.Header.Get("User-Agent") != "test-agent" {
			http.Error(w, "headers", http.StatusBadRequest)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/digest":
			body, _ := io.ReadAll(r.Body)
			t0 := New(body)
			n, _ := t0.Then(Append([]byte("nonce")))
			n, _ = n.Then(SHA256())
			n.Attest(PendingAttestation(srv.URL))
			commitment = n.Msg
			b, _ := t0.Bytes()
			_, _ = w.Write(b)
		case r.Method == http.MethodGet && r.URL.Path == "/timestamp/"+hex.EncodeToString(commitment):
			t0 := New(commitment)
			n, _ := t0.Then(SHA256())
			n.Attest(BitcoinAttestation(800000))
			b, _ := t0.Bytes()
			_, _ = w.Write(b)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/timestamp/"):
			http.NotFound(w, r)
		default:
			http.Error(w, "no", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()
	c := NewClient(5*time.Second, "test-agent")
	ctx := context.Background()

	ts, err := c.Submit(ctx, srv.URL+"/", digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if got := Inspect(ts).Pending; len(got) != 1 || got[0] != srv.URL {
		t.Fatalf("pending %v", got)
	}
	if _, err := c.Upgrade(ctx, srv.URL, []byte("unknown")); !errors.Is(err, ErrNotYet) {
		t.Errorf("unknown commitment: %v", err)
	}
	up, err := c.Upgrade(ctx, srv.URL, commitment)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Find(commitment).Merge(up); err != nil {
		t.Fatal(err)
	}
	if !ts.HasBitcoin() {
		t.Error("upgrade lost")
	}
}

func TestClient_Refuses(t *testing.T) {
	digest := sha256.Sum256([]byte("entry"))
	mux := http.NewServeMux()
	// An answer that is no proof.
	mux.HandleFunc("/other/digest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "<html>maintenance</html>")
	})
	// An answer too large.
	mux.HandleFunc("/large/digest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte{tagSHA256}, maxResponseSize+1))
	})
	// A redirect, to anywhere.
	mux.HandleFunc("/redirect/digest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
	})
	// An error status.
	mux.HandleFunc("/fail/", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewClient(5*time.Second, "")
	ctx := context.Background()
	for _, base := range []string{"/other", "/large", "/redirect", "/fail"} {
		if _, err := c.Submit(ctx, srv.URL+base, digest[:]); err == nil {
			t.Errorf("%s: submit accepted", base)
		}
	}
	if _, err := c.Upgrade(ctx, srv.URL+"/fail", digest[:]); err == nil || errors.Is(err, ErrNotYet) {
		t.Errorf("upgrade at a failing calendar: %v", err)
	}
}

func TestEsplora(t *testing.T) {
	hdr, err := ParseBlockHeader(vecGDPBlock)
	if err != nil {
		t.Fatal(err)
	}
	lie := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/block-height/912095":
			_, _ = io.WriteString(w, vecGDPHash)
		case "/api/block/" + vecGDPHash + "/header":
			h := hdr
			if lie {
				h[40] ^= 1
			}
			_, _ = io.WriteString(w, hex.EncodeToString(h[:]))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	e := Esplora{Base: srv.URL + "/api/", Client: NewClient(5*time.Second, "")}
	got, err := e.HeaderAt(context.Background(), vecGDPHeight)
	if err != nil || got != hdr {
		t.Fatalf("HeaderAt = %x, %v", got, err)
	}
	// A header that does not hash to the block the server names.
	lie = true
	if _, err := e.HeaderAt(context.Background(), vecGDPHeight); err == nil {
		t.Error("a header of another block was accepted")
	}
	if _, err := e.HeaderAt(context.Background(), 1); err == nil {
		t.Error("an unknown height was answered")
	}
}
