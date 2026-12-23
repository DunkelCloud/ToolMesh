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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// product is a system the setup skill connects, together with its test
// instance from targets.compose.yml.
type product struct {
	name       string
	label      string // how a person names it in the task
	address    string // what a person would give as its address
	apiURL     string // what has to end up in backends.yaml
	credential string // variable the credential belongs in
	// seed creates a read-only credential in the test instance and returns
	// the value of the variable.
	seed func(ctx context.Context, t *targets) (string, error)
}

// Names of the products, as Compose profile and service, backend and DADL.
const (
	netbox  = "netbox"
	checkmk = "checkmk"
	zammad  = "zammad"
)

//nolint:gosec // G101: names of variables and addresses of test instances, no credentials
var products = []product{
	{
		name: netbox, label: "NetBox",
		address: "http://netbox:8080", apiURL: "http://netbox:8080/api",
		credential: "CREDENTIAL_NETBOX_TOKEN", seed: seedNetBox,
	},
	{
		name: checkmk, label: "Checkmk",
		address: "http://checkmk:5000/cmk/", apiURL: "http://checkmk:5000/cmk/check_mk/api/1.0",
		credential: "CREDENTIAL_CHECKMK_AUTOMATION_SECRET", seed: seedCheckmk,
	},
	{
		name: zammad, label: "Zammad",
		address: "http://zammad:3000", apiURL: "http://zammad:3000/api/v1",
		credential: "CREDENTIAL_ZAMMAD_TOKEN", seed: seedZammad,
	},
}

// seedNetBox adds a site, so that the first call has something to return, and
// provisions a token that may only read.
func seedNetBox(ctx context.Context, t *targets) (string, error) {
	const api = "http://localhost:8080/api"
	provision := func(write bool) (string, error) {
		out, err := t.exec(ctx, netbox, "", "curl", "-sS", "-X", "POST", api+"/users/tokens/provision/",
			"-H", "Content-Type: application/json", "-d", fmt.Sprintf(
				`{"username":"admin","password":"admin-test-only","write_enabled":%t,"description":"agentinstall"}`, write))
		if err != nil {
			return "", err
		}
		return netBoxToken(out)
	}
	admin, err := provision(true)
	if err != nil {
		return "", err
	}
	// 201 for a new site, 400 when an earlier run has created it.
	code, err := t.exec(ctx, netbox, "", "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
		"-X", "POST", api+"/dcim/sites/", "-H", "Authorization: Bearer "+admin,
		"-H", "Content-Type: application/json", "-d", `{"name":"Test site","slug":"test-site"}`)
	if err != nil {
		return "", err
	}
	if code != "201" && code != "400" {
		return "", fmt.Errorf("answer %s of NetBox to a new site", code)
	}
	return provision(false)
}

// netBoxToken joins the two parts of a version 2 token from the answer of the
// provisioning endpoint.
func netBoxToken(answer string) (string, error) {
	var tok struct {
		Version int    `json:"version"`
		Key     string `json:"key"`
		Token   string `json:"token"`
	}
	if err := json.Unmarshal([]byte(answer), &tok); err != nil {
		return "", fmt.Errorf("token answer of NetBox: %w", err)
	}
	if tok.Key == "" || tok.Token == "" {
		return "", fmt.Errorf("no version 2 token in the answer of NetBox (version %d)", tok.Version)
	}
	return "nbt_" + tok.Key + "." + tok.Token, nil
}

// seedCheckmk adds a host, so that the first call has something to return, and
// a user who may only monitor.
func seedCheckmk(ctx context.Context, t *targets) (string, error) {
	const api = "http://localhost:5000/cmk/check_mk/api/1.0"
	secret, err := randomHex(16)
	if err != nil {
		return "", err
	}
	suffix, err := randomHex(3)
	if err != nil {
		return "", err
	}
	user := "toolmesh-" + suffix // a rerun meets the users of earlier runs
	post := func(path, body, known string) error {
		out, err := t.exec(ctx, checkmk, "", "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
			"-X", "POST", api+path,
			"-H", "Authorization: Bearer cmkadmin admin-test-only", "-H", "If-Match: *",
			"-H", "Content-Type: application/json", "-H", "Accept: application/json", "-d", body)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(out, "2") && out != known {
			return fmt.Errorf("answer %s of Checkmk to %s", out, path)
		}
		return nil
	}
	if err := post("/domain-types/user_config/collections/all", fmt.Sprintf(
		`{"username":%q,"fullname":"Installation test","auth_option":{"auth_type":"automation","secret":%q},"roles":["user"],"contactgroups":["all"]}`,
		user, secret), ""); err != nil {
		return "", err
	}
	// 400 when an earlier run has created the host.
	if err := post("/domain-types/host_config/collections/all",
		`{"folder":"/","host_name":"test-host","attributes":{"ipaddress":"127.0.0.1"}}`, "400"); err != nil {
		return "", err
	}
	if err := post("/domain-types/activation_run/actions/activate-changes/invoke",
		`{"redirect":false,"sites":[],"force_foreign_changes":true}`, ""); err != nil {
		return "", err
	}
	return user + " " + secret, nil
}

// zammadSeed creates an agent and a token that may only do what an agent may.
const zammadSeed = `
UserInfo.current_user_id = 1
agent = User.create_or_update(login: "installation-test", firstname: "Installation", lastname: "Test",
  email: "installation-test@example.com", password: "Test-only-0123456789", active: true,
  roles: Role.where(name: "Agent"), group_ids: Group.pluck(:id))
token = Token.create!(action: "api", persistent: true, user_id: agent.id, name: "agentinstall",
  preferences: { permission: ["ticket.agent"] })
puts "TOKEN=#{token.token}"
`

func seedZammad(ctx context.Context, t *targets) (string, error) {
	out, err := t.exec(ctx, zammad, zammadSeed, "bash", "-lc", "cd /opt/zammad && bundle exec rails r - 2>/dev/null")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		if token, ok := strings.CutPrefix(strings.TrimSpace(line), "TOKEN="); ok && token != "" {
			return token, nil
		}
	}
	return "", errors.New("no token in the answer of Zammad")
}
