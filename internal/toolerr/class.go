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

package toolerr

import (
	"errors"
	"slices"
	"strings"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Class says what kind of failure ended a tool call, in one of a few fixed
// words. Unlike a code, which a DADL may choose freely and a script branches
// on, a class carries nothing of the call: it can be counted, reported and
// put into a support request without a look at what is in it.
type Class string

// The classes of a failed call. A failure that fits none of them has the
// class "".
const (
	// ClassAuth: the API did not accept the credentials (401), a login or a
	// token request failed, or a credential is not set.
	ClassAuth Class = "auth"
	// ClassPermission: the API knows the account and refuses the call (403).
	ClassPermission Class = "permission"
	// ClassSchema: the call does not fit the description of the tool or the
	// API: arguments that were refused, by ToolMesh or by the API (400,
	// 422), or a defect of the DADL.
	ClassSchema Class = "schema"
	// ClassTimeout: a deadline passed before the answer came (408 included).
	ClassTimeout Class = "timeout"
	// ClassConnection: no answer, because the name did not resolve, nobody
	// took the TCP connection, or the TCP or TLS connection failed or broke.
	ClassConnection Class = "connection"
	// ClassTarget: the target answered with any other failure, such as 404,
	// 409, 429 or 5xx.
	ClassTarget Class = "target"
	// ClassPolicy: ToolMesh itself refused the call: authorization, a gate
	// policy, or a hint the caller has to read first.
	ClassPolicy Class = "policy"
)

// Classes returns every class, in the order they are listed in.
func Classes() []Class {
	return []Class{ClassAuth, ClassPermission, ClassSchema, ClassTimeout, ClassConnection, ClassTarget, ClassPolicy}
}

// Known reports whether c is one of Classes.
func (c Class) Known() bool { return slices.Contains(Classes(), c) }

// UserCredentialCodePrefix starts the code of a call that lacks a credential
// of its user; the reason follows, as in "user_credential_missing".
const UserCredentialCodePrefix = "user_credential_" //nolint:gosec // prefix of an error code, not a credential

// codeClasses maps the semantic codes ToolMesh assigns to their class.
var codeClasses = map[string]Class{
	CodeDenied:       ClassPolicy,
	CodeGateRejected: ClassPolicy,

	dadl.ErrCodeUnauthorized:     ClassAuth,
	dadl.ErrCodeForbidden:        ClassPermission,
	dadl.ErrCodeInvalidInput:     ClassSchema,
	dadl.ErrCodeInvalidTransform: ClassSchema,
	dadl.ErrCodeTimeout:          ClassTimeout,

	dadl.ErrCodeNotFound:             ClassTarget,
	dadl.ErrCodeConflict:             ClassTarget,
	dadl.ErrCodeRateLimited:          ClassTarget,
	dadl.ErrCodeInternal:             ClassTarget,
	dadl.ErrCodeUnavailable:          ClassTarget,
	dadl.ErrCodeClientError:          ClassTarget,
	dadl.ErrCodeServerError:          ClassTarget,
	dadl.ErrCodeUnexpectedStatus:     ClassTarget,
	dadl.ErrCodeNotReady:             ClassTarget,
	dadl.ErrCodeResponseTooLarge:     ClassTarget,
	dadl.ErrCodeUploadIncomplete:     ClassTarget,
	dadl.ErrCodeUploadInProgress:     ClassTarget,
	dadl.ErrCodeUploadOutcomeUnknown: ClassTarget,
}

// IsUserCredentialCode reports whether code says that the calling user has not
// stored a credential of their own. The user can do that without the operator.
func IsUserCredentialCode(code string) bool {
	return strings.HasPrefix(code, UserCredentialCodePrefix)
}

// ClassOfCode returns the class of a failure with the given semantic code
// and HTTP status. The code decides when it is one ToolMesh knows: a DADL
// maps a status to such a code because the API uses the status for something
// else than usual, for example 403 for a rate limit. A code of the DADL's own
// making says nothing here, and the status decides. The class is "" when
// neither tells.
func ClassOfCode(code string, httpStatus int) Class {
	if class, ok := codeClasses[code]; ok {
		return class
	}
	if IsUserCredentialCode(code) {
		return ClassAuth
	}
	if httpStatus == 0 {
		return ""
	}
	return codeClasses[dadl.DefaultSemanticCode(httpStatus)]
}

// classedError is an error whose class the place that raised it knows.
type classedError struct {
	class Class
	err   error
}

// Error implements error with the text of the error inside.
func (e *classedError) Error() string { return e.err.Error() }

// Unwrap returns the error inside.
func (e *classedError) Unwrap() error { return e.err }

// WithClass returns err marked with class, for a failure whose kind only the
// place that raises it knows. The text stays as it is. An error that carries
// a class already keeps it: the place nearest to the cause knows best.
func WithClass(class Class, err error) error {
	if err == nil || class == "" || MarkedClass(err) != "" {
		return err
	}
	return &classedError{class: class, err: err}
}

// MarkedClass returns the class WithClass gave err or an error in its chain,
// "" when there is none.
func MarkedClass(err error) Class {
	var marked *classedError
	if errors.As(err, &marked) {
		return marked.class
	}
	return ""
}
