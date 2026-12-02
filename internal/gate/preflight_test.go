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

package gate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

const (
	testPolicyLimit   = "limit.js"
	testReasonLimit   = "limited"
	testUserPreflight = "preflight-user"
	testPolicyRefuse  = "refuse.js"
	testReasonRefuse  = "refused"
)

// logRecord is a line of the JSON log with the attributes of a policy's
// refusal.
type logRecord struct {
	Level  string `json:"level"`
	Msg    string `json:"msg"`
	Policy string `json:"policy"`
	Tool   string `json:"tool"`
	User   string `json:"user"`
	Error  string `json:"error"`
}

// takeLogRecords decodes the JSON log lines in buf and empties it.
func takeLogRecords(t *testing.T, buf *bytes.Buffer) []logRecord {
	t.Helper()
	var out []logRecord
	sc := bufio.NewScanner(bytes.NewReader(buf.Bytes()))
	for sc.Scan() {
		var r logRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("log line %q: %v", sc.Text(), err)
		}
		out = append(out, r)
	}
	buf.Reset()
	return out
}

// TestGate_Evaluate_PreflightRefusalNotWarned: a policy's refusal of a call
// is logged as exactly one warning that names the policy, the tool, the
// user and the error. The same refusal in a preflight is logged at debug
// level only, under a message of its own, so that an overview of
// tell_me_my_rights, which asks about every tool, writes no warnings. The
// result is the same either way.
func TestGate_Evaluate_PreflightRefusalNotWarned(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, testPolicyRefuse, `if (ctx.phase === "pre") { throw "`+testReasonRefuse+`"; }`)
	var buf bytes.Buffer
	g, err := New(dir, slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	takeLogRecords(t, &buf) // the "loaded policy" line
	call := GateContext{User: userctx.UserContext{UserID: testUserPreflight}, Tool: testToolName, Params: map[string]any{}, Phase: PhasePre}
	preflight := call
	preflight.Preflight = true
	wantReason := "policy " + testPolicyRefuse + ": " + testReasonRefuse
	want := logRecord{Policy: testPolicyRefuse, Tool: testToolName, User: testUserPreflight, Error: testReasonRefuse}

	const preflights = 3
	for i := range preflights {
		res, err := g.Evaluate(preflight)
		if err != nil || res.Allowed || res.Policy != testPolicyRefuse || res.Reason != wantReason {
			t.Fatalf("preflight %d = %+v, %v; want refused by %s with %q", i+1, res, err, testPolicyRefuse, wantReason)
		}
	}
	recs := takeLogRecords(t, &buf)
	if len(recs) != preflights {
		t.Fatalf("preflights logged %d lines %+v, want %d", len(recs), recs, preflights)
	}
	for _, r := range recs {
		w := want
		w.Level, w.Msg = slog.LevelDebug.String(), msgPolicyRejectedPreflight
		if r != w {
			t.Errorf("preflight logged %+v, want %+v", r, w)
		}
	}

	res, err := g.Evaluate(call)
	if err != nil || res.Allowed || res.Policy != testPolicyRefuse || res.Reason != wantReason {
		t.Fatalf("call = %+v, %v; want refused by %s with %q", res, err, testPolicyRefuse, wantReason)
	}
	want.Level, want.Msg = slog.LevelWarn.String(), msgPolicyRejectedRequest
	if recs := takeLogRecords(t, &buf); len(recs) != 1 || recs[0] != want {
		t.Errorf("call logged %+v, want exactly %+v", recs, want)
	}
}

// TestGate_Evaluate_PreflightNotRecorded: a preflight is not a call, so it
// does not count for rate limiting; and the pipeline reports a refusal as a
// Rejection that names the evaluator, the policy and the reason.
func TestGate_Evaluate_PreflightNotRecorded(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, testPolicyLimit, `if (ctx.rateLimitExceeded(1)) { throw "`+testReasonLimit+`"; }`)
	g, err := New(dir, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p := NewPipeline([]Evaluator{g})
	call := GateContext{User: userctx.UserContext{UserID: testUserPreflight}, Tool: testToolName, Params: map[string]any{}}
	preflight := call
	preflight.Preflight = true

	for i := range 3 {
		if _, err := p.EvaluatePre(preflight); err != nil {
			t.Fatalf("preflight %d: %v, want it to pass: nothing was called yet", i+1, err)
		}
	}
	if _, err := p.EvaluatePre(call); err != nil {
		t.Fatalf("first call: %v, want it to pass: the preflights were not recorded", err)
	}
	_, err = p.EvaluatePre(call)
	var rej *Rejection
	if !errors.As(err, &rej) || rej.Evaluator != "goja" || rej.Policy != testPolicyLimit || rej.Reason != "policy "+testPolicyLimit+": "+testReasonLimit {
		t.Fatalf("second call: %v, want a Rejection by %s", err, testPolicyLimit)
	}
	if want := "evaluator goja rejected: policy " + testPolicyLimit + ": " + testReasonLimit; err.Error() != want {
		t.Errorf("error text = %q, want %q", err.Error(), want)
	}
}
