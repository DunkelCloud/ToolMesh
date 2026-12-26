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

package scriptproc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Jobs of the tests, run by the test binary as its own worker.
func init() {
	Register("test.echo", func(_ *Worker, spec json.RawMessage) (any, error) {
		return spec, nil
	})
	// A worker that stops reading the server's messages: it sends calls
	// without waiting for their answers, so that its reader stalls once the
	// first answer waits unread, and the server's large answers fill the
	// pipe.
	Register("test.deaf", func(w *Worker, _ json.RawMessage) (any, error) {
		for id := uint64(100); id < 105; id++ {
			_ = w.out.send(frame{Kind: kindCall, ID: id, Name: "big"})
		}
		select {}
	})
	Register("test.call", func(w *Worker, spec json.RawMessage) (any, error) {
		w.Log("adding")
		reply, err := w.Call("add", spec)
		if err != nil {
			return nil, err
		}
		return reply, nil
	})
	Register("test.env", func(_ *Worker, _ json.RawMessage) (any, error) {
		return os.Environ(), nil
	})
	Register("test.recurse", func(_ *Worker, _ json.RawMessage) (any, error) {
		return deep(0), nil
	})
	Register("test.allocate", func(_ *Worker, _ json.RawMessage) (any, error) {
		var keep [][]byte
		for {
			chunk := make([]byte, 1<<20)
			for i := range chunk {
				chunk[i] = byte(i)
			}
			keep = append(keep, chunk)
			if len(keep) > 1<<20 {
				return len(keep), nil
			}
		}
	})
	Register("test.spin", func(_ *Worker, _ json.RawMessage) (any, error) {
		n := 0
		for {
			n++
			if n < 0 {
				return n, nil
			}
		}
	})
	Register("test.stoppable", func(w *Worker, _ json.RawMessage) (any, error) {
		stopped := make(chan string, 1)
		w.OnStop(func(reason string) { stopped <- reason })
		return "stopped: " + <-stopped, nil
	})
	Register("test.large", func(_ *Worker, _ json.RawMessage) (any, error) {
		return strings.Repeat("x", MaxValueBytes+1), nil
	})
	RegisterLimited("test.limited", 2<<20, func(w *Worker, spec json.RawMessage) (any, error) {
		return w.Call("large", strings.Repeat("x", 1<<20+len(spec)))
	})
	Register("test.panic", func(_ *Worker, _ json.RawMessage) (any, error) {
		panic("the job fails")
	})
}

// deep recurses until the stack runs out.
func deep(n int) int {
	var buf [1024]byte
	buf[n%len(buf)] = 1
	return deep(n+1) + int(buf[0]) //nolint:staticcheck // SA5007: the test needs the stack to run out
}

func TestMain(m *testing.M) {
	RunWorkerIfAsked()
	os.Exit(m.Run())
}

func TestRunEcho(t *testing.T) {
	got, err := Run(context.Background(), "test.echo", map[string]any{"a": 1}, Host{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if string(got) != `{"a":1}` {
		t.Errorf("result = %s, want {\"a\":1}", got)
	}
}

// TestRun_MessageLimitOfAJob pins that a kind of job can have a smaller limit
// for what its worker sends, and that a worker which passes it is ended
// before the server has read the message.
func TestRun_MessageLimitOfAJob(t *testing.T) {
	called := 0
	host := Host{Call: func(string, json.RawMessage) any { called++; return "done" }}
	if got, err := Run(t.Context(), "test.limited", "", host); err != nil || string(got) != `"done"` {
		t.Fatalf("below the limit: %s, %v", got, err)
	}
	_, err := Run(t.Context(), "test.limited", strings.Repeat("x", 1<<20), host)
	if !errors.Is(err, ErrValueTooLarge) || !strings.Contains(err.Error(), "larger than 2 MB") {
		t.Errorf("err = %v", err)
	}
	if called != 1 {
		t.Errorf("%d calls, want none with the message that is too long", called)
	}
}

func TestRunCallAndLog(t *testing.T) {
	var lines []string
	host := Host{
		Call: func(name string, args json.RawMessage) any {
			if name != "add" {
				return "unknown"
			}
			var xs []int
			_ = json.Unmarshal(args, &xs)
			sum := 0
			for _, x := range xs {
				sum += x
			}
			return sum
		},
		Log: func(line string) { lines = append(lines, line) },
	}
	got, err := Run(context.Background(), "test.call", []int{1, 2, 3}, host)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if string(got) != "6" {
		t.Errorf("result = %s, want 6", got)
	}
	if len(lines) != 1 || lines[0] != "adding" {
		t.Errorf("log = %q, want [adding]", lines)
	}
}

func TestRunWorkerEnvironment(t *testing.T) {
	t.Setenv("CREDENTIAL_SECRET_TOKEN", "do-not-pass") //nolint:gosec // a marker, not a secret
	got, err := Run(context.Background(), "test.env", nil, Host{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var env []string
	if err := json.Unmarshal(got, &env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(key) {
		case envWorker, "TZ", "SYSTEMROOT":
		default:
			t.Errorf("worker environment holds %q", key)
		}
	}
}

func TestRunEndsWorkerThatNestsTooDeeply(t *testing.T) {
	_, err := Run(context.Background(), "test.recurse", nil, Host{})
	assertExit(t, err, ErrNesting)
}

func TestRunEndsWorkerAtMemoryLimit(t *testing.T) {
	setMemoryLimit(t, 64<<20)
	_, err := Run(context.Background(), "test.allocate", nil, Host{})
	assertExit(t, err, ErrMemoryLimit)
	if !strings.Contains(err.Error(), "64 MB") {
		t.Errorf("error %q does not name the limit", err)
	}
}

func TestRunEndsWorkerThatOutlivesItsTime(t *testing.T) {
	p, err := Start(context.Background(), "test.spin", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = p.Serve(ctx, Host{})
	assertExit(t, err, ErrStopped)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond+stopGrace+5*time.Second {
		t.Errorf("worker ended after %s", elapsed)
	}
}

func TestRunStopsScriptAtItsTime(t *testing.T) {
	p, err := Start(context.Background(), "test.stoppable", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	got, err := p.Serve(ctx, Host{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if string(got) != `"stopped: context deadline exceeded"` {
		t.Errorf("result = %s", got)
	}
}

func TestRunRefusesValueTooLarge(t *testing.T) {
	_, err := Run(context.Background(), "test.large", nil, Host{})
	assertExit(t, err, ErrValueTooLarge)
}

func TestRunReportsPanicOfJob(t *testing.T) {
	_, err := Run(context.Background(), "test.panic", nil, Host{})
	if err == nil || !strings.Contains(err.Error(), "the job failed") {
		t.Fatalf("err = %v, want the job's failure", err)
	}
}

func TestRunUnknownJob(t *testing.T) {
	_, err := Run(context.Background(), "test.none", nil, Host{})
	if err == nil || !strings.Contains(err.Error(), "no handler") {
		t.Fatalf("err = %v, want no handler", err)
	}
}

func TestRunRefusedInWorker(t *testing.T) {
	t.Setenv(envWorker, "1")
	if _, err := Run(context.Background(), "test.echo", nil, Host{}); !errors.Is(err, errNoWorker) {
		t.Fatalf("err = %v, want %v", err, errNoWorker)
	}
}

func TestSetMemoryLimitRefusesTooSmall(t *testing.T) {
	if err := SetMemoryLimit(1 << 20); err == nil {
		t.Fatal("SetMemoryLimit(1 MB) = nil, want an error")
	}
}

// setMemoryLimit sets the memory limit for the test.
func setMemoryLimit(t *testing.T, n int64) {
	t.Helper()
	old := MemoryLimit()
	if err := SetMemoryLimit(n); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { memoryLimit.Store(old) })
}

// assertExit fails the test unless err is an ExitError for reason.
func assertExit(t *testing.T, err error, reason error) {
	t.Helper()
	var exit *ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("err = %v, want an ExitError", err)
	}
	if !errors.Is(err, reason) {
		t.Fatalf("err = %v (status %d, detail %q), want %v", err, exit.Status, exit.Detail(), reason)
	}
}

// TestServeEndsWorkerThatStopsReading: a worker that no longer reads what the
// server writes is ended at the end of its time all the same.
func TestServeEndsWorkerThatStopsReading(t *testing.T) {
	p, err := Start(context.Background(), "test.deaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	big := strings.Repeat("x", 4<<20)
	start := time.Now()
	_, err = p.Serve(ctx, Host{Call: func(string, json.RawMessage) any { return big }})
	assertExit(t, err, ErrStopped)
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond+stopGrace+5*time.Second {
		t.Errorf("Serve returned after %s", elapsed)
	}
}

// TestDecodeValueLimits: the server refuses a value from a worker beyond the
// limits a worker applies, and a number without a float64 form.
func TestDecodeValueLimits(t *testing.T) {
	cases := map[string]string{
		"too deep":       strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2),
		"too many":       "[" + strings.Repeat("0,", MaxValues) + "0]",
		"infinite":       `{"a": 1e999}`,
		"two values":     `1 2`,
		"not terminated": `{"a": [1, 2`,
	}
	for name, data := range cases {
		if v, err := DecodeValue(json.RawMessage(data)); err == nil {
			t.Errorf("%s: decoded to %T, want an error", name, v)
		}
	}
	v, err := DecodeValue(json.RawMessage(`{"n": 3, "f": 1.5, "big": 18446744073709551616, "s": ["x", true, null]}`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	m := v.(map[string]any)
	if m["n"] != int64(3) || m["f"] != 1.5 || m["big"] != float64(1<<64) {
		t.Errorf("numbers = %#v %#v %#v", m["n"], m["f"], m["big"])
	}
	if list, _ := m["s"].([]any); len(list) != 3 || list[0] != "x" || list[1] != true || list[2] != nil {
		t.Errorf("list = %#v", m["s"])
	}
}

// TestSelfTest: a worker starts and answers, from a working directory that
// exists.
func TestSelfTest(t *testing.T) {
	if err := SelfTest(context.Background()); err != nil {
		t.Fatalf("SelfTest: %v", err)
	}
	if _, err := os.Stat(workerDir()); err != nil {
		t.Errorf("the working directory of a worker: %v", err)
	}
}
