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

package audit

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

// Factory creates an AuditStore instance from configuration.
type Factory func(config map[string]string) (AuditStore, error)

var (
	mu       sync.RWMutex
	registry = make(map[string]Factory)
)

// Register registers an AuditStore factory under a name.
// Typically called from init().
func Register(name string, factory Factory) {
	mu.Lock()
	defer mu.Unlock()
	if _, exists := registry[name]; exists {
		panic(fmt.Sprintf("audit: store %q already registered", name))
	}
	registry[name] = factory
}

// New creates an AuditStore instance by its registered name. A
// comma-separated list of names, such as "log,sqlite", creates each and
// returns a MultiStore that records in all of them.
func New(name string, config map[string]string) (AuditStore, error) {
	names, err := ParseNames(name)
	if err != nil {
		return nil, err
	}
	stores := make([]AuditStore, 0, len(names))
	for _, n := range names {
		mu.RLock()
		factory, exists := registry[n]
		mu.RUnlock()
		if !exists {
			return nil, fmt.Errorf("audit: unknown store type %q (registered: %v)", n, Names())
		}
		s, err := factory(config)
		if err != nil {
			for _, made := range stores {
				if c, ok := made.(io.Closer); ok {
					_ = c.Close()
				}
			}
			return nil, err
		}
		stores = append(stores, s)
	}
	if len(stores) == 1 {
		return stores[0], nil
	}
	return NewMultiStore(names, stores), nil
}

// ParseNames splits a comma-separated list of store names, trimming white
// space. It refuses an empty list, an empty entry and a name given twice.
func ParseNames(list string) ([]string, error) {
	var names []string
	for part := range strings.SplitSeq(list, ",") {
		n := strings.TrimSpace(part)
		if n == "" {
			return nil, fmt.Errorf("audit: empty store name in %q", list)
		}
		if slices.Contains(names, n) {
			return nil, fmt.Errorf("audit: store %q named twice in %q", n, list)
		}
		names = append(names, n)
	}
	return names, nil
}

// Names returns all registered store names.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	return names
}
