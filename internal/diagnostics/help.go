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

package diagnostics

import (
	"net/url"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/version"
)

const (
	// newIssueURL is where a request for help is written, and setupTemplate
	// the form it uses (.github/ISSUE_TEMPLATE).
	newIssueURL   = "https://github.com/DunkelCloud/ToolMesh/issues/new"
	setupTemplate = "setup-help.yml"
	// Fields of the form that the link fills in.
	setupFieldVersion = "version"
	setupFieldClass   = "error-class"

	// DoctorHint says how to run the report of an installation.
	DoctorHint = "toolmesh doctor (in Docker: docker compose exec toolmesh /toolmesh doctor)"
)

// SetupHelpURL returns the address of a request for help with the setup, on
// GitHub, with the version of ToolMesh filled in and, unless class is "", the
// class of the failure. Opening it sends nothing else and publishes nothing:
// the operator writes the request and decides about it there.
func SetupHelpURL(class toolerr.Class) string {
	q := url.Values{}
	q.Set("template", setupTemplate)
	q.Set(setupFieldVersion, version.Version)
	if class != "" {
		q.Set(setupFieldClass, string(class))
	}
	return newIssueURL + "?" + q.Encode()
}
