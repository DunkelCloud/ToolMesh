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
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
)

// The list of backends.yaml and the keys of an entry a command writes.
const (
	listBackends = "backends"
	keyTransport = "transport"
	keyDADL      = "dadl"
	keyURL       = "url"
)

// dadlSuffix is the end of the name of a DADL file.
const dadlSuffix = ".dadl"

// backendName is what a backend can be called. Its name opens the names of
// its tools, for which MCP allows these characters.
var backendName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// newBackend is a backend to add.
type newBackend struct {
	name string
	dadl string // <name>.dadl when empty
	url  string
}

// backendAdd runs "toolmesh backend add".
func (a *admin) backendAdd(args []string) (err error) {
	var b newBackend
	fs := a.flags()
	fs.StringVar(&b.dadl, "dadl", "", "")
	fs.StringVar(&b.url, "url", "", "")
	if b.name, err = a.parseOne(fs, args, "name"); err != nil {
		return err
	}
	return a.addBackend(b)
}

// addBackend adds a REST backend.
func (a *admin) addBackend(b newBackend) error {
	switch {
	case !backendName.MatchString(b.name):
		return usagef("the name opens the names of the tools and can have letters, digits, - and _ only")
	case b.name == echoBackendName:
		return usagef("%q is the name of ToolMesh's own backend; choose another one", b.name)
	}
	f, err := openConfigFile(a.cfg.BackendsConfigPath)
	if err != nil {
		return err
	}
	var entries backend.BackendConfig
	if problems := backend.CheckBackendConfig(f.data, &entries); len(problems) > 0 && len(entries.Backends) == 0 {
		return fmt.Errorf("%s has an error that needs to be corrected first: %w", f.path, problems[0].Err)
	}
	if slices.ContainsFunc(entries.Backends, func(e backend.BackendEntry) bool { return e.Name == b.name }) {
		return fmt.Errorf("%s has a backend %q already", f.path, b.name)
	}
	file, err := a.findDADL(b)
	if err != nil {
		return err
	}
	path := resolvePath(a.cfg.DADLDir, file)
	if b.url == "" {
		if b.url, err = a.missingURL(path, file); err != nil {
			return err
		}
	}
	fields := []yamlfile.Field{{Key: keyName, Value: b.name}, {Key: keyTransport, Value: backend.TransportREST}, {Key: keyDADL, Value: file}}
	if b.url != "" {
		if err := checkURL(b.url); err != nil {
			return err
		}
		fields = append(fields, yamlfile.Field{Key: keyURL, Value: yamlfile.Quoted(b.url)})
	}
	data, err := yamlfile.AppendItem(f.data, listBackends, fields)
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	check, err := a.write(f, data, modeConfigFile, path, fmt.Sprintf("The backend %q is in %s, with the API of %s.", b.name, f.path, file))
	if err != nil {
		return err
	}
	a.noteCredentials(check, b.name, file)
	return nil
}

// findDADL returns the file name of the DADL as an entry writes it: relative
// to the DADL directory. A path to a file in that directory, as a shell
// completes it, is as good as the name.
func (a *admin) findDADL(b newBackend) (string, error) {
	file := b.dadl
	if file == "" {
		file = b.name + dadlSuffix
	}
	info, err := os.Stat(resolvePath(a.cfg.DADLDir, file))
	if err == nil && info.Mode().IsRegular() {
		return file, nil
	}
	if base := filepath.Base(file); base != file {
		given, err1 := os.Stat(file)
		there, err2 := os.Stat(filepath.Join(a.cfg.DADLDir, base))
		if err1 == nil && err2 == nil && os.SameFile(given, there) {
			return base, nil
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("the DADL file %s cannot be read: %s", file, reasonOf(err))
	}
	text := fmt.Sprintf("there is no DADL file %s in %s", file, a.cfg.DADLDir)
	if names := a.dadlFiles(); len(names) > 0 {
		text += "; there are " + commaList(names)
	}
	if b.dadl == "" {
		text += "; name one with --dadl"
	}
	return "", errors.New(text + ". DADL files for many APIs: https://dadl.ai/browse")
}

// dadlFiles lists the DADL files there are.
func (a *admin) dadlFiles() []string {
	paths, _ := filepath.Glob(filepath.Join(a.cfg.DADLDir, "*"+dadlSuffix)) // fails only for a bad pattern
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = filepath.Base(p)
	}
	return names
}

// missingURL returns the address of the API when the DADL names none, as one
// for software people run themselves: it asks for it. The address is empty
// when the DADL has one.
func (a *admin) missingURL(path, file string) (string, error) {
	spec, err := dadl.Parse(path)
	if err != nil || hasAddress(spec.Backend.BaseURL) {
		return "", nil // the check reports the error with its line
	}
	if a.terminal == nil {
		return "", usagef("%s names no address of the API; give it with --url", file)
	}
	return a.terminal.ask(file + " names no address of the API. Its URL, for example https://api.example.com: ")
}

// hasAddress reports whether the base_url of a DADL is an address, and not a
// place for one such as "{INSTANCE_URL}".
func hasAddress(base string) bool {
	u, err := url.Parse(base)
	return err == nil && u.Host != "" && !strings.ContainsAny(base, "{}")
}

// checkURL refuses an address of an API that would not work, or that holds a
// secret. It does not repeat the address, for the same reason.
func checkURL(address string) error {
	u, err := url.Parse(address)
	switch {
	case err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "":
		return usagef("the URL is no address like https://api.example.com")
	case u.User != nil:
		return usagef("the URL has a user name or a password in it; leave them out, credentials do not belong in backends.yaml")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.HasSuffix(address, "#"):
		return usagef("the URL has a ? or a # in it; give the address the paths of the API begin with")
	}
	return nil
}

// noteCredentials names the credentials the new backend reads. It says
// nothing about their values, and asks for none.
func (a *admin) noteCredentials(check *configCheck, name, file string) {
	var set, missing, optional []string
	for _, e := range check.entries {
		if e.entry.Name != name {
			continue
		}
		for _, c := range e.state.Credentials {
			switch {
			case c.Set:
				set = append(set, c.Variable)
			case c.Optional:
				optional = append(optional, c.Variable)
			default:
				missing = append(missing, c.Variable)
			}
		}
	}
	if len(set) > 0 {
		a.sayf("Its credential is set: %s.", commaList(set))
	}
	if len(missing) > 0 {
		a.sayf("It needs the credential %s. The setup section of %s says where to get it.", commaList(missing), file)
	}
	if len(optional) > 0 {
		a.sayf("It can use the credential %s, and works without.", commaList(optional))
	}
	if len(missing)+len(optional) > 0 {
		a.sayf("Set it in .env and restart ToolMesh, with Compose: docker compose up -d")
		return
	}
	a.sayf("A running ToolMesh loads the backend within 5 seconds.")
}
