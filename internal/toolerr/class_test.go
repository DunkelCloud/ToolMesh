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
	"fmt"
	"net/http"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

func TestClassOfCode(t *testing.T) {
	tests := []struct {
		name   string
		code   string
		status int
		want   Class
	}{
		{"nothing known", "", 0, ""},
		{"401", "", http.StatusUnauthorized, ClassAuth},
		{"403", "", http.StatusForbidden, ClassPermission},
		{"400", "", http.StatusBadRequest, ClassSchema},
		{"422", "", http.StatusUnprocessableEntity, ClassSchema},
		{"408", "", http.StatusRequestTimeout, ClassTimeout},
		{"404", "", http.StatusNotFound, ClassTarget},
		{"409", "", http.StatusConflict, ClassTarget},
		{"429", "", http.StatusTooManyRequests, ClassTarget},
		{"418", "", http.StatusTeapot, ClassTarget},
		{"500", "", http.StatusInternalServerError, ClassTarget},
		{"504 is an answer", "", http.StatusGatewayTimeout, ClassTarget},
		{"an error that comes with 200", "", http.StatusOK, ClassTarget},
		{"a known code decides over the status", dadl.ErrCodeRateLimited, http.StatusForbidden, ClassTarget},
		{"a code of the DADL leaves it to the status", "quota_used_up", http.StatusForbidden, ClassPermission},
		{"a code of the DADL without a status", "quota_used_up", 0, ""},
		{"the generic code", CodeToolError, 0, ""},
		{"timeout without an answer", dadl.ErrCodeTimeout, 0, ClassTimeout},
		{"refused by ToolMesh", CodeDenied, 0, ClassPolicy},
		{"refused by a gate", CodeGateRejected, 0, ClassPolicy},
		{"credential of the user", UserCredentialCodePrefix + "missing", 0, ClassAuth},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassOfCode(tc.code, tc.status); got != tc.want {
				t.Errorf("ClassOfCode(%q, %d) = %q, want %q", tc.code, tc.status, got, tc.want)
			}
		})
	}
}

// Every status of an error has a class, so that the errors without one are
// those that never got an answer.
func TestClassOfCode_EveryErrorStatus(t *testing.T) {
	for status := 400; status < 600; status++ {
		if class := ClassOfCode("", status); !class.Known() {
			t.Errorf("status %d has the class %q", status, class)
		}
	}
}

func TestClass_Known(t *testing.T) {
	for _, c := range Classes() {
		if !c.Known() {
			t.Errorf("%q is not known", c)
		}
	}
	for _, c := range []Class{"", "Auth", "api.example.com"} {
		if c.Known() {
			t.Errorf("%q is known", c)
		}
	}
}

func TestWithClass(t *testing.T) {
	cause := errors.New("no answer")

	err := WithClass(ClassConnection, cause)
	if err.Error() != cause.Error() || !errors.Is(err, cause) {
		t.Errorf("the mark changed the error: %v", err)
	}
	outer := WithClass(ClassAuth, fmt.Errorf("log in: %w", err))
	if got := MarkedClass(outer); got != ClassConnection {
		t.Errorf("class = %q, want the one nearest to the cause", got)
	}

	if WithClass(ClassAuth, nil) != nil {
		t.Error("no error became one")
	}
	if got := WithClass("", cause); got != cause { //nolint:errorlint // the very same error is meant
		t.Errorf("an empty class wrapped the error: %#v", got)
	}
	if got := MarkedClass(cause); got != "" {
		t.Errorf("class of an unmarked error = %q", got)
	}
}
