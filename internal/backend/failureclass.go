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

package backend

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// ErrorClass returns the class of the failure err stands for, "" when err
// does not tell: a call its caller canceled is one of those. A class the
// error was marked with (toolerr.WithClass) stands. Otherwise an answer of
// the API decides, and without one what the connection did.
func ErrorClass(err error) toolerr.Class {
	if err == nil {
		return ""
	}
	if class := toolerr.MarkedClass(err); class != "" {
		return class
	}
	var apiErr *dadl.APIError
	if errors.As(err, &apiErr) {
		return toolerr.ClassOfCode(apiErr.Code, apiErr.HTTPStatus)
	}
	if errors.Is(err, context.Canceled) {
		return ""
	}
	if neverConnected(err) {
		// Also when it took too long: an address that is wrong or behind a
		// firewall often gives no answer at all, instead of a refusal.
		return toolerr.ClassConnection
	}
	if isTimeout(err) {
		return toolerr.ClassTimeout
	}
	if isConnectionFailure(err) {
		return toolerr.ClassConnection
	}
	var (
		exchangeErr *dadl.AuthExchangeError
		userCredErr *credentials.UserCredentialError
	)
	if errors.As(err, &exchangeErr) || errors.As(err, &userCredErr) {
		return toolerr.ClassAuth
	}
	var sshErr *sshConnectError
	if errors.As(err, &sshErr) {
		return sshErr.class()
	}
	var toolErr *toolerr.Error
	if errors.As(err, &toolErr) {
		return toolerr.ClassOfCode(toolErr.Code, toolErr.HTTPStatus)
	}
	return ""
}

// withClass marks err with the class ErrorClass finds, and with fallback when
// the error itself does not tell. The error decides first because the place
// that raises it only knows what it was about to do: a login that gets no
// answer is a problem of the connection, not of the credentials.
func withClass(err error, fallback toolerr.Class) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	class := ErrorClass(err)
	if class == "" {
		class = fallback
	}
	return toolerr.WithClass(class, err)
}

// ResultClass returns the class of the failure an error result stands for,
// "" when the result does not tell or is no error result.
func ResultClass(result *ToolResult) toolerr.Class {
	if result == nil || !result.IsError {
		return ""
	}
	if result.FailureClass != "" {
		return result.FailureClass
	}
	code, _ := result.Metadata[metadataKeyErrorCode].(string)
	return toolerr.ClassOfCode(code, metadataInt(result.Metadata[metadataKeyStatusCode]))
}

// withResultClass gives an error result a class that says more than its code
// does, and leaves the result alone when there is none.
func withResultClass(result *ToolResult, class toolerr.Class) *ToolResult {
	if class != "" {
		result.FailureClass = class
	}
	return result
}

// isTimeout reports whether err says that a deadline passed.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

// opDial is the operation net names in the error of a connect that failed.
const opDial = "dial"

// neverConnected reports whether err comes from before there was a TCP
// connection: the name did not resolve, or nobody took the connection.
func neverConnected(err error) bool {
	var (
		opErr  *net.OpError
		dnsErr *net.DNSError
	)
	return errors.As(err, &dnsErr) || errors.As(err, &opErr) && opErr.Op == opDial
}

// isConnectionFailure reports whether err comes from a connection that failed
// or ended too early, or from a TLS handshake that failed.
func isConnectionFailure(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) || isTLSFailure(err)
}
