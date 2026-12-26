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
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// How long a shutdown waits: for the calls in flight to end by themselves,
// and for those it then cancels to end with an error and be recorded.
const (
	shutdownGrace       = 10 * time.Second
	shutdownCancelGrace = 2 * time.Second
)

// cancelRequests gives the requests of srv contexts that all end when the
// function it returns is called.
func cancelRequests(srv *http.Server) context.CancelFunc {
	ctx, cancel := context.WithCancel(context.Background())
	srv.BaseContext = func(net.Listener) context.Context { return ctx }
	return cancel
}

// shutdownServer ends srv. Calls in flight have grace to end. What runs then
// is canceled, see cancelRequests, and has afterCancel to end as a failed
// call: a process that ends in the middle of it leaves no audit entry of what
// it did.
func shutdownServer(srv *http.Server, cancelAll context.CancelFunc, grace, afterCancel time.Duration, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	err := srv.Shutdown(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		logger.Warn("shutdown: canceling the calls still in flight", "after", grace.String())
		cancelAll()
		last, cancelLast := context.WithTimeout(context.Background(), afterCancel)
		defer cancelLast()
		err = srv.Shutdown(last)
	}
	if err != nil {
		logger.Error("http server shutdown error", "error", err)
	}
}
