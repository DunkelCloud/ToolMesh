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

package credentials

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Reasons a user credential cannot be supplied (UserCredentialError.Reason).
const (
	// UserCredentialMissing: the calling user has stored no account for
	// the backend.
	UserCredentialMissing = "missing"
	// UserCredentialUnknownAccount: the call names an account the user has
	// not stored.
	UserCredentialUnknownAccount = "unknown_account"
	// UserCredentialAmbiguous: the user has several accounts and the call
	// names none.
	UserCredentialAmbiguous = "ambiguous_account"
	// UserCredentialIncomplete: the account lacks one of the backend's
	// credentials.
	UserCredentialIncomplete = "incomplete"
	// UserCredentialUnreadable: one is stored but cannot be decrypted.
	UserCredentialUnreadable = "unreadable"
	// UserCredentialNoUser: the call carries no user, as a background check
	// does.
	UserCredentialNoUser = "no_user"
	// UserCredentialStoreFailed: the user store failed.
	UserCredentialStoreFailed = "store_failed"
	// UserCredentialSuperseded: the API has replaced a credential of the
	// account, and the one that replaces it could not be stored.
	UserCredentialSuperseded = "superseded"
)

// AccountParam is the parameter every tool of a backend with user
// credentials takes besides its own: the label of the calling user's
// account to use.
const AccountParam = "account"

// UserCredentialError is returned when a backend needs a credential of the
// calling user and there is none to send. It does not wrap
// ErrCredentialNotFound: a call that lacks its user's credential fails and
// is never sent without authentication, and it never falls back to a
// credential of the instance.
//
// The message is written for the caller of the tool, an agent or its user,
// and says what to do: which accounts there are to choose from, or where
// the user adds one.
type UserCredentialError struct {
	Backend string
	Name    string
	UserID  string
	// Account is the account the call asked for or resolved to, "" when
	// none.
	Account string
	// Accounts are the labels of the accounts the user has stored for the
	// backend.
	Accounts []string
	Reason   string
	// EnrollURL is the page where the user stores the credential, "" when
	// this ToolMesh has no public address configured.
	EnrollURL string
	// Err is the store's error for UserCredentialStoreFailed, for logs. It
	// is not part of the error chain: errors.Is must never find
	// ErrCredentialNotFound through this error, whatever a store wraps.
	Err error
}

// neverThroughTools closes the messages that send the user to the page.
const neverThroughTools = "Credentials are never passed through a tool call."

// Error implements error.
func (e *UserCredentialError) Error() string {
	where := "the credentials page of this ToolMesh (path " + EnrollPath + ")"
	if e.EnrollURL != "" {
		where = e.EnrollURL
	}
	stored := strings.Join(e.Accounts, ", ")
	switch e.Reason {
	case UserCredentialNoUser:
		return fmt.Sprintf("backend %q uses credentials of the calling user, and this call has no user", e.Backend)
	case UserCredentialUnknownAccount:
		if len(e.Accounts) == 0 {
			return fmt.Sprintf("user %q has no account %q stored for backend %q, and no other one either. "+
				"The user has to add it at %s; then repeat the call. %s", e.UserID, e.Account, e.Backend, where, neverThroughTools)
		}
		return fmt.Sprintf("user %q has no account %q stored for backend %q. Stored accounts: %s. "+
			"Pass one of them as %q, or the user adds the account at %s. %s",
			e.UserID, e.Account, e.Backend, stored, AccountParam, where, neverThroughTools)
	case UserCredentialAmbiguous:
		return fmt.Sprintf("user %q has several accounts stored for backend %q: %s. Pass the one to use as %q.",
			e.UserID, e.Backend, stored, AccountParam)
	case UserCredentialIncomplete:
		return fmt.Sprintf("the account %q of user %q for backend %q lacks a credential (%s). "+
			"The user has to complete it at %s; then repeat the call. %s",
			e.Account, e.UserID, e.Backend, strings.ToLower(e.Name), where, neverThroughTools)
	case UserCredentialUnreadable:
		return fmt.Sprintf("the credentials of account %q that user %q stored for backend %q can no longer be read. "+
			"The user has to store them again at %s; then repeat the call. %s",
			e.Account, e.UserID, e.Backend, where, neverThroughTools)
	case UserCredentialStoreFailed:
		return fmt.Sprintf("the credentials of user %q for backend %q could not be read from the user credential store", e.UserID, e.Backend)
	case UserCredentialSuperseded:
		return fmt.Sprintf("the API of backend %q has replaced a credential (%s) of account %q of user %q, and ToolMesh could not store the one that replaces it. "+
			"The call is not sent with the old one, which no longer works. Repeat the call; if it keeps failing, the log of ToolMesh names the cause, "+
			"and the user can get a new one from the API and store it at %s (the one stored before does not work again). %s",
			e.Backend, strings.ToLower(e.Name), e.Account, e.UserID, where, neverThroughTools)
	default:
		return fmt.Sprintf("backend %q needs credentials of its own for every user, and user %q has stored none. "+
			"The user has to add them at %s; then repeat the call. %s",
			e.Backend, e.UserID, where, neverThroughTools)
	}
}

// EnrollPath is the path of the page where users store their credentials.
const EnrollPath = "/credentials"

// accountKey carries the account a call selected through its context.
type accountKey struct{}

// WithAccount returns ctx with the label of the user's account the call
// selected.
func WithAccount(ctx context.Context, account string) context.Context {
	return context.WithValue(ctx, accountKey{}, account)
}

// AccountFromContext returns the account label a call selected, "" when it
// named none.
func AccountFromContext(ctx context.Context) string {
	a, _ := ctx.Value(accountKey{}).(string)
	return a
}

// UserScopedStore answers the credential names an operator declared as
// per user from a UserStore, in the namespace of the calling user, one of
// the user's accounts and one backend, and every other name from the
// delegate. A per-user name is never read from the delegate, whether or
// not the user has stored a value.
type UserScopedStore struct {
	delegate  CredentialStore
	users     UserStore
	backend   string
	names     map[string]bool
	enrollURL string
	// optional holds the per-user names an account may go without
	// (WithOptional), jsonValues those whose value is a JSON object
	// (WithJSONValues).
	optional   map[string]bool
	jsonValues map[string]bool
}

// NewUserScopedStore wraps delegate for the backend entry named backend:
// the credential names in names come from users. enrollURL is the address
// of the credentials page for messages, "" when unknown.
func NewUserScopedStore(delegate CredentialStore, users UserStore, backend string, names []string, enrollURL string) *UserScopedStore {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		if k := userCredentialKey(n); k != "" {
			set[k] = true
		}
	}
	return &UserScopedStore{delegate: delegate, users: users, backend: backend, names: set, enrollURL: enrollURL}
}

// WithOptional marks per-user names as ones an account may go without and
// returns the store. Get answers such a name that the account does not hold
// with ErrCredentialNotFound instead of a UserCredentialError, so that a
// reader which can do without the value, such as an optional field of a
// session login, leaves it out. A value that is stored and cannot be read
// stays an error: a limit that cannot be read is not no limit. Names that
// are not per user are ignored.
func (s *UserScopedStore) WithOptional(names ...string) *UserScopedStore {
	s.optional = s.keysOf(names)
	return s
}

// WithJSONValues marks per-user names whose value is a JSON object, not a
// plain secret, and returns the store. Names that are not per user are
// ignored.
func (s *UserScopedStore) WithJSONValues(names ...string) *UserScopedStore {
	s.jsonValues = s.keysOf(names)
	return s
}

// keysOf returns the key forms of those names that are per user.
func (s *UserScopedStore) keysOf(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		if k := userCredentialKey(n); k != "" && s.names[k] {
			set[k] = true
		}
	}
	return set
}

// PerUser reports whether name is read from the calling user's namespace.
func (s *UserScopedStore) PerUser(name string) bool {
	return s.names[userCredentialKey(name)]
}

// Optional reports whether name is a per-user name an account may go
// without.
func (s *UserScopedStore) Optional(name string) bool {
	return s.optional[userCredentialKey(name)]
}

// JSONValue reports whether the value of the per-user name is a JSON
// object.
func (s *UserScopedStore) JSONValue(name string) bool {
	return s.jsonValues[userCredentialKey(name)]
}

// PerUserNames returns the per-user names in their key form, sorted.
func (s *UserScopedStore) PerUserNames() []string {
	out := make([]string, 0, len(s.names))
	for n := range s.names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// fail builds the error of a lookup for tenant.
func (s *UserScopedStore) fail(tenant TenantInfo, reason, name string, accounts []string, err error) error {
	return &UserCredentialError{
		Backend: s.backend, Name: userCredentialKey(name), UserID: tenant.UserID,
		Account: tenant.Account, Accounts: accounts,
		Reason: reason, EnrollURL: s.enrollURL, Err: err,
	}
}

// Accounts returns the labels of the accounts userID has stored for the
// backend, sorted. An account counts as stored when it holds any of the
// backend's per-user credentials.
func (s *UserScopedStore) Accounts(ctx context.Context, userID string) ([]string, error) {
	if s.users == nil {
		return nil, nil
	}
	infos, err := s.users.ListUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, info := range infos {
		if info.Backend != s.backend || !s.names[info.Name] {
			continue
		}
		if !slices.Contains(out, info.Account) {
			out = append(out, info.Account)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ResolveAccount returns the account the call of tenant uses: the one it
// names, which the user must have stored, or without a name the user's
// only account. A user with several accounts has to name one; the error
// lists them.
func (s *UserScopedStore) ResolveAccount(ctx context.Context, tenant TenantInfo) (string, error) {
	if tenant.UserID == "" || s.users == nil {
		return "", s.fail(tenant, UserCredentialNoUser, "", nil, nil)
	}
	accounts, err := s.Accounts(ctx, tenant.UserID)
	if err != nil {
		return "", s.fail(tenant, UserCredentialStoreFailed, "", nil, err)
	}
	if tenant.Account != "" {
		account, ok := NormalizeAccount(tenant.Account)
		if !ok || !slices.Contains(accounts, account) {
			return "", s.fail(tenant, UserCredentialUnknownAccount, "", accounts, nil)
		}
		return account, nil
	}
	switch len(accounts) {
	case 0:
		return "", s.fail(tenant, UserCredentialMissing, "", nil, nil)
	case 1:
		return accounts[0], nil
	}
	return "", s.fail(tenant, UserCredentialAmbiguous, "", accounts, nil)
}

// Get implements CredentialStore. A per-user name is read from the account
// of tenant; without one it is resolved as ResolveAccount does.
func (s *UserScopedStore) Get(ctx context.Context, logicalName string, tenant TenantInfo) (string, error) {
	if !s.PerUser(logicalName) {
		return s.delegate.Get(ctx, logicalName, tenant)
	}
	account, err := s.ResolveAccount(ctx, tenant)
	if err != nil {
		return "", err
	}
	tenant.Account = account
	val, err := s.users.GetUser(ctx, UserSlot{UserID: tenant.UserID, Backend: s.backend, Account: account, Name: logicalName})
	switch {
	case err == nil && val != "":
		return val, nil
	case err == nil, errors.Is(err, ErrCredentialNotFound):
		if !s.Optional(logicalName) {
			return "", s.fail(tenant, UserCredentialIncomplete, logicalName, nil, nil)
		}
		// The listing has to agree that there is none: a store whose
		// failure reads as "not found" must not make a value disappear
		// that a reader may then go without.
		held, lerr := s.holds(ctx, tenant.UserID, account, logicalName)
		switch {
		case lerr != nil:
			return "", s.fail(tenant, UserCredentialStoreFailed, logicalName, nil, lerr)
		case held:
			return "", s.fail(tenant, UserCredentialStoreFailed, logicalName, nil, errors.New("the store lists the credential and does not return it"))
		}
		return "", fmt.Errorf("account %q holds no %s, which it may go without: %w", account, userCredentialKey(logicalName), ErrCredentialNotFound)
	case errors.Is(err, ErrUserCredentialUnreadable):
		return "", s.fail(tenant, UserCredentialUnreadable, logicalName, nil, nil)
	case errors.Is(err, ErrUserCredentialSuperseded):
		return "", s.fail(tenant, UserCredentialSuperseded, logicalName, nil, err)
	default:
		return "", s.fail(tenant, UserCredentialStoreFailed, logicalName, nil, err)
	}
}

// CanRotate reports whether the credential name can be one that its API
// replaces while ToolMesh runs: it is one users store, and the user store
// is a UserRotator.
func (s *UserScopedStore) CanRotate(name string) bool {
	if !s.PerUser(name) {
		return false
	}
	_, ok := s.users.(UserRotator)
	return ok
}

// rotatingSlot returns the slot of the per-user credential name of the
// account in tenant, and the store that renews it. The account is taken as
// tenant names it and not resolved: the caller works on the account it read
// the value from. A name that is not per user has no such slot: the
// instance's credential store is read-only.
func (s *UserScopedStore) rotatingSlot(name string, tenant TenantInfo) (UserRotator, UserSlot, error) {
	if !s.PerUser(name) {
		return nil, UserSlot{}, fmt.Errorf("credential %q of backend %q is not one its users store, and a credential of the instance cannot be replaced", userCredentialKey(name), s.backend)
	}
	rotator, ok := s.users.(UserRotator)
	if !ok {
		return nil, UserSlot{}, fmt.Errorf("the store for credentials of users cannot replace a value in place (credential %q of backend %q)", userCredentialKey(name), s.backend)
	}
	account, ok := NormalizeAccount(tenant.Account)
	if tenant.UserID == "" || !ok {
		return nil, UserSlot{}, fmt.Errorf("credential %q of backend %q: the call names no user and account", userCredentialKey(name), s.backend)
	}
	return rotator, UserSlot{UserID: tenant.UserID, Backend: s.backend, Account: account, Name: name}, nil
}

// LockCredential makes the caller the only one that renews the per-user
// credential name of the account in tenant until it calls unlock, across
// every backend adapter that reads the same user store. It fails when ctx
// ends first.
func (s *UserScopedStore) LockCredential(ctx context.Context, name string, tenant TenantInfo) (unlock func(), err error) {
	rotator, slot, err := s.rotatingSlot(name, tenant)
	if err != nil {
		return nil, err
	}
	return rotator.LockUser(ctx, slot)
}

// SwapCredential stores next as the per-user credential name of the account
// in tenant, in place of prev, as one write. When the account does not hold
// prev, nothing is changed and the error wraps ErrUserCredentialChanged.
// When it holds prev and next could not be stored, the error is a
// UserCredentialError with the reason UserCredentialSuperseded, as every
// read of the credential is until next is stored. Any other failure of the
// store is a UserCredentialError with another reason.
func (s *UserScopedStore) SwapCredential(ctx context.Context, name string, tenant TenantInfo, prev, next string) error {
	rotator, slot, err := s.rotatingSlot(name, tenant)
	if err != nil {
		return err
	}
	err = rotator.SwapUser(ctx, slot, prev, next)
	switch {
	case err == nil, errors.Is(err, ErrUserCredentialChanged):
		return err
	case errors.Is(err, ErrUserCredentialUnreadable):
		return s.fail(tenant, UserCredentialUnreadable, name, nil, nil)
	case errors.Is(err, ErrUserCredentialSuperseded):
		return s.fail(tenant, UserCredentialSuperseded, name, nil, err)
	default:
		return s.fail(tenant, UserCredentialStoreFailed, name, nil, err)
	}
}

// holds reports whether the listing of userID shows a value under name for
// the account at this backend.
func (s *UserScopedStore) holds(ctx context.Context, userID, account, name string) (bool, error) {
	infos, err := s.users.ListUser(ctx, userID)
	if err != nil {
		return false, err
	}
	key := userCredentialKey(name)
	for _, info := range infos {
		if info.Backend == s.backend && info.Account == account && info.Name == key {
			return true, nil
		}
	}
	return false, nil
}

// ListByPrefix implements PrefixLister with the delegate's credentials
// only: credentials of users are never listed.
func (s *UserScopedStore) ListByPrefix(ctx context.Context, prefix string, tenant TenantInfo) (map[string]string, error) {
	lister, ok := s.delegate.(PrefixLister)
	if !ok {
		return map[string]string{}, nil
	}
	all, err := lister.ListByPrefix(ctx, prefix, tenant)
	if err != nil {
		return nil, err
	}
	for name := range all {
		if s.PerUser(name) {
			delete(all, name)
		}
	}
	return all, nil
}

// Healthy implements CredentialStore.
func (s *UserScopedStore) Healthy(ctx context.Context) error {
	return s.delegate.Healthy(ctx)
}
