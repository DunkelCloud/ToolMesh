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
	"context"
	"errors"
	"fmt"
	"io"
)

// MultiStore records every entry in several stores, such as the log for a
// log pipeline and SQLite for queries. A store that fails does not keep the
// entry from the others.
type MultiStore struct {
	names  []string
	stores []AuditStore
}

// NewMultiStore returns a store that records in each of stores; names name
// them in errors, in the same order.
func NewMultiStore(names []string, stores []AuditStore) *MultiStore {
	return &MultiStore{names: names, stores: stores}
}

// Record records the entry in every store. It returns the errors of the
// stores that failed, joined; the others have the entry.
func (m *MultiStore) Record(ctx context.Context, entry AuditEntry) error {
	var errs []error
	for i, s := range m.stores {
		if err := s.Record(ctx, entry); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m.names[i], err))
		}
	}
	return errors.Join(errs...)
}

// CountFailures returns store with failed called for every entry it could not
// record. A call is answered all the same when its entry cannot be written,
// so the count is what an operator can alert on.
func CountFailures(store AuditStore, failed func()) AuditStore {
	return &countingStore{AuditStore: store, failed: failed}
}

// countingStore is the store of CountFailures.
type countingStore struct {
	AuditStore
	failed func()
}

// Record implements AuditStore.
func (c *countingStore) Record(ctx context.Context, entry AuditEntry) error {
	err := c.AuditStore.Record(ctx, entry)
	if err != nil {
		c.failed()
	}
	return err
}

// Query answers from the first store that supports queries.
func (m *MultiStore) Query(ctx context.Context, filter AuditFilter) ([]AuditEntry, error) {
	for _, s := range m.stores {
		entries, err := s.Query(ctx, filter)
		if errors.Is(err, ErrQueryNotSupported) {
			continue
		}
		return entries, err
	}
	return nil, ErrQueryNotSupported
}

// Healthy returns nil when every store is healthy.
func (m *MultiStore) Healthy(ctx context.Context) error {
	var errs []error
	for i, s := range m.stores {
		if err := s.Healthy(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m.names[i], err))
		}
	}
	return errors.Join(errs...)
}

// Close closes the stores that can be closed.
func (m *MultiStore) Close() error {
	var errs []error
	for i, s := range m.stores {
		if c, ok := s.(io.Closer); ok {
			if err := c.Close(); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", m.names[i], err))
			}
		}
	}
	return errors.Join(errs...)
}
