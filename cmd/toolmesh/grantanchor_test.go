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
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/grantanchor"
	"github.com/DunkelCloud/ToolMesh/internal/ots"
	"github.com/dop251/goja"
)

// The BIP-322 test vector key and its address.
const (
	proofTestWIF     = "L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k" //nolint:gosec // published test vector key, holds nothing
	proofTestAddress = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l"
	proofTestID      = "abcdefghij"
	proofTestHeight  = 900123
	flagDataDir      = "-data-dir"
)

// signProofStatement signs a statement with the approval page's bip322.js.
func signProofStatement(t *testing.T, msg string) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "internal", "grants", "web", "bip322.js"))
	if err != nil {
		t.Fatal(err)
	}
	vm := goja.New()
	if _, err := vm.RunScript("bip322.js", string(src)); err != nil {
		t.Fatal(err)
	}
	v, err := vm.RunString(fmt.Sprintf("ToolMeshBIP322.signMessage(ToolMeshBIP322.parsePrivateKey(%q), %q)", proofTestWIF, msg))
	if err != nil {
		t.Fatal(err)
	}
	return v.String()
}

// proofDataDir returns a data directory with one signed approval whose
// window reached Bitcoin block proofTestHeight, and the merkle root the
// block must have.
func proofDataDir(t *testing.T) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	store, err := grantanchor.OpenStore(filepath.Join(dir, grantanchor.StoreFile))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	st := "ToolMesh grant approval, version 1\n\nI approve the request below with the key of my address.\n\n" +
		"ToolMesh: https://toolmesh.example.com\nRequest: " + proofTestID + "\nNonce: 00\nApprover: carla\nAddress: " + proofTestAddress + "\n\nKit: ops-admin\n"
	rec := grantanchor.Record{ApprovedAt: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC), From: grantanchor.FromApproval,
		Address: proofTestAddress, Signature: signProofStatement(t, st), Statement: st}
	ctx := context.Background()
	if _, err := store.Add(ctx, rec, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.FormWindows(ctx, 1, 1); err != nil {
		t.Fatal(err)
	}
	ws, err := store.Unanchored(ctx, 1)
	if err != nil || len(ws) != 1 {
		t.Fatalf("windows %v, %v", ws, err)
	}
	w := ws[0]
	root := ots.New(w.Root)
	n, _ := root.Then(ots.Append([]byte("calendar")))
	n, _ = n.Then(ots.SHA256())
	n.Attest(ots.PendingAttestation("https://alice.btc.calendar.opentimestamps.org"))
	b, _ := n.Then(ots.SHA256())
	b.Attest(ots.BitcoinAttestation(proofTestHeight))
	if w.Proof, err = root.Bytes(); err != nil {
		t.Fatal(err)
	}
	w.SubmittedAt = time.Now()
	if err := store.SaveProgress(ctx, w, nil); err != nil {
		t.Fatal(err)
	}
	return dir, b.Msg
}

func runProofCmd(args ...string) (int, string) {
	var out, errOut bytes.Buffer
	code := runProof(args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func TestProofCommand(t *testing.T) {
	dir, merkleRoot := proofDataDir(t)
	outDir := t.TempDir()

	code, out := runProofCmd(proofCmdList, flagDataDir, dir)
	if code != proofOK || !strings.Contains(out, proofTestID) || !strings.Contains(out, fmt.Sprintf("in Bitcoin block %d", proofTestHeight)) || !strings.Contains(out, "carla") {
		t.Fatalf("list = %d:\n%s", code, out)
	}

	code, out = runProofCmd(proofCmdExport, flagDataDir, dir, "-out", outDir, proofTestID)
	if code != proofOK {
		t.Fatalf("export = %d:\n%s", code, out)
	}
	record := filepath.Join(outDir, proofTestID+".approval.txt")
	for _, f := range []string{record, record + ".ots"} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("export wrote no %s: %v", f, err)
		}
	}

	// Without a header source the block stays unchecked, and the command
	// says which merkle root the block must have.
	code, out = runProofCmd(proofCmdVerify, record)
	if code != proofNotYet || !strings.Contains(out, "signature    valid") || !strings.Contains(out, explorerHex(merkleRoot)) {
		t.Fatalf("verify offline = %d:\n%s", code, out)
	}

	// Against an Esplora server that has the block.
	var hdr ots.BlockHeader
	copy(hdr[36:68], merkleRoot)
	binary.LittleEndian.PutUint32(hdr[68:72], uint32(time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC).Unix())) //nolint:gosec // test time fits
	esplora := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case fmt.Sprintf("/block-height/%d", proofTestHeight):
			_, _ = io.WriteString(w, hdr.Hash())
		case "/block/" + hdr.Hash() + "/header":
			_, _ = io.WriteString(w, hex.EncodeToString(hdr[:]))
		default:
			http.NotFound(w, r)
		}
	}))
	defer esplora.Close()
	code, out = runProofCmd(proofCmdVerify, "-esplora", esplora.URL, record)
	if code != proofOK || !strings.Contains(out, "PROVEN: this signed approval existed before 2026-12-05T13:00:00Z") {
		t.Fatalf("verify = %d:\n%s", code, out)
	}

	// A block whose merkle root differs.
	hdr[40] ^= 1
	code, out = runProofCmd(proofCmdVerify, "-esplora", esplora.URL, record)
	if code != proofFailed || !strings.Contains(out, "DOES NOT MATCH") {
		t.Fatalf("verify against another block = %d:\n%s", code, out)
	}

	// A changed record does not verify.
	data, _ := os.ReadFile(record) //nolint:gosec // a file of the test
	changed := filepath.Join(outDir, "changed.txt")
	if err := os.WriteFile(changed, //nolint:gosec // G703: a path in the test's temporary directory
		bytes.Replace(data, []byte("Kit: ops-admin"), []byte("Kit: everything"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = runProofCmd(proofCmdVerify, changed, record+".ots")
	if code != proofFailed || !strings.Contains(out, "INVALID") {
		t.Fatalf("verify of a changed record = %d:\n%s", code, out)
	}
}

func TestProofCommand_Refuses(t *testing.T) {
	dir, _ := proofDataDir(t)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{nil, proofUsage},
		{[]string{"nonsense"}, proofUsage},
		{[]string{proofCmdExport, flagDataDir, dir}, proofUsage},
		{[]string{proofCmdExport, flagDataDir, dir, "../etc/passwd"}, proofUsage},
		{[]string{proofCmdExport, flagDataDir, dir, "unknownid0"}, proofFailed},
		{[]string{proofCmdList, flagDataDir, t.TempDir()}, proofFailed},
		{[]string{proofCmdVerify}, proofUsage},
		{[]string{proofCmdVerify, filepath.Join(dir, "missing.txt")}, proofFailed},
	} {
		if code, out := runProofCmd(tc.args...); code != tc.want {
			t.Errorf("proof %v = %d, want %d:\n%s", tc.args, code, tc.want, out)
		}
	}
	// list on a directory without a store creates none.
	empty := t.TempDir()
	_, _ = runProofCmd(proofCmdList, flagDataDir, empty)
	if _, err := os.Stat(filepath.Join(empty, grantanchor.StoreFile)); err == nil {
		t.Error("list created a store")
	}
}
