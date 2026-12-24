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

package mcp

import (
	"context"
	"sync"
)

// pendingAnswer is the answer to a tools/call that has not been sent yet.
// What the call holds on to until then, such as the slot of an execute_code
// run, bounds how many answers wait in memory for clients that do not read.
type pendingAnswer struct {
	mu   sync.Mutex
	sent bool
	then []func()
}

type pendingAnswerKey struct{}

// withPendingAnswer returns ctx for a call whose answer goes to a client, and
// the answer, on which done has to be called once it is out or given up.
func withPendingAnswer(ctx context.Context) (context.Context, *pendingAnswer) {
	a := &pendingAnswer{}
	return context.WithValue(ctx, pendingAnswerKey{}, a), a
}

// answerOf returns the pending answer of the call of ctx, nil without one.
func answerOf(ctx context.Context) *pendingAnswer {
	a, _ := ctx.Value(pendingAnswerKey{}).(*pendingAnswer)
	return a
}

// whenSent runs f once the answer is out: at once when it is already, or
// when there is none.
func (a *pendingAnswer) whenSent(f func()) {
	if a != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.sent {
			a.then = append(a.then, f)
			return
		}
	}
	f()
}

// done notes that the answer is out, or that nobody waits for it any more.
func (a *pendingAnswer) done() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sent = true
	for _, f := range a.then {
		f()
	}
	a.then = nil
}
