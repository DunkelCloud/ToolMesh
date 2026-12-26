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
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// SSHKeyFileSetting is the name CredentialStates lists the private key of an
// SSH backend under when it comes from a file and not from a credential.
const SSHKeyFileSetting = "ssh.key_file"

// The settings of an SSH backend that name a credential.
const (
	sshKeyCredentialSetting        = "ssh.key_credential"        //nolint:gosec // name of a setting, not a credential
	sshPassphraseCredentialSetting = "ssh.passphrase_credential" //nolint:gosec // name of a setting, not a credential
)

// reachTimeout bounds one attempt to reach the target of a backend.
const reachTimeout = 5 * time.Second

// Inspectable is implemented by the backends whose setup can be looked at
// without calling a tool and without authenticating: nothing here spends a
// login, a token or a refresh token.
type Inspectable interface {
	// CredentialStates lists the credentials the backend reads and says
	// which of them are set.
	CredentialStates(ctx context.Context) []dadl.CredentialState
	// Reach connects to the target the way a call would, without sending a
	// credential. ErrorClass tells what the error it returns stands for.
	Reach(ctx context.Context) error
}

// CheckMCPTarget returns why ToolMesh can never connect to the MCP server of
// an entry, whatever runs there: no command to start, or no address. The
// error does not quote the url, which can hold a password.
func CheckMCPTarget(entry BackendEntry) error {
	switch entry.Transport {
	case transportTypeSTDIO:
		if entry.Command == "" {
			return errors.New("transport stdio needs command: the program of the MCP server")
		}
	case transportTypeHTTP:
		u, err := url.Parse(entry.URL)
		if err != nil || u.Host == "" || (u.Scheme != urlSchemeHTTP && u.Scheme != urlSchemeHTTPS) {
			return errors.New("transport http needs url: the http or https address of the MCP server")
		}
	}
	return nil
}

// CredentialStates implements Inspectable.
func (a *RESTAdapter) CredentialStates(ctx context.Context) []dadl.CredentialState {
	if a.auth == nil {
		return nil
	}
	return a.auth.CredentialStates(ctx)
}

// Reach implements Inspectable: any answer of the API's host counts, also a
// refusal.
func (a *RESTAdapter) Reach(ctx context.Context) error {
	return reachHTTP(ctx, a.httpClient.Transport, a.spec.Backend.BaseURL)
}

// CredentialStates implements Inspectable. A key file counts as set when it
// can be read; it is listed by its setting, not by its path.
func (a *SSHAdapter) CredentialStates(ctx context.Context) []dadl.CredentialState {
	var states []dadl.CredentialState
	if a.keyFile != "" {
		f, err := os.Open(a.keyFile)
		if err == nil {
			_ = f.Close()
		}
		states = append(states, dadl.CredentialState{Name: SSHKeyFileSetting, Field: SSHKeyFileSetting, Set: err == nil, Missing: err != nil})
	}
	for _, c := range []struct{ field, name string }{
		{sshKeyCredentialSetting, a.keyCredential},
		{sshPassphraseCredentialSetting, a.passphraseCredential},
	} {
		if c.name != "" {
			states = append(states, dadl.StateOfCredential(ctx, a.creds, c.field, c.name))
		}
	}
	return states
}

// CheckLogin returns what of the backend's login cannot work whatever the
// hosts answer: a known_hosts file that cannot be read, and a private key
// that is none or does not open with the passphrase. It connects to no host.
func (a *SSHAdapter) CheckLogin(ctx context.Context) (knownHostsErr, keyErr error) {
	_, knownHostsErr = knownhosts.New(a.knownHosts)
	_, keyErr = a.signer(ctx)
	return knownHostsErr, keyErr
}

// Reach implements Inspectable: it opens a TCP connection to every host and
// closes it again. The first host that is not reached is the error.
func (a *SSHAdapter) Reach(ctx context.Context) error {
	for _, host := range a.hosts {
		dialCtx, cancel := context.WithTimeout(ctx, reachTimeout)
		conn, err := a.dial(dialCtx, "tcp", host.addr)
		cancel()
		if err != nil {
			return fmt.Errorf("connect to %s: %w", host.name, withClass(err, toolerr.ClassConnection))
		}
		_ = conn.Close()
	}
	return nil
}

// ReachMCP connects to the MCP server of a transport: http entry without its
// API key. Any answer counts, also a refusal.
func ReachMCP(ctx context.Context, entry BackendEntry) error {
	return reachHTTP(ctx, http.DefaultTransport, entry.URL)
}

// reachHTTP sends a HEAD request without any credential to rawURL and reports
// whether an answer came. The query is left out, because a configured URL may
// carry a key there. Redirects are not followed.
func reachHTTP(ctx context.Context, transport http.RoundTripper, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return toolerr.WithClass(toolerr.ClassSchema, errors.New("the configured URL cannot be read"))
	}
	target := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	ctx, cancel := context.WithTimeout(ctx, reachTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target.String(), http.NoBody)
	if err != nil {
		return toolerr.WithClass(toolerr.ClassSchema, errors.New("the configured URL cannot be read"))
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return withClass(redactTransportError(err), toolerr.ClassConnection)
	}
	_ = resp.Body.Close()
	return nil
}
