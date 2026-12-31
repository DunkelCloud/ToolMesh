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

package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

// APIKeyEntry represents an API key from apikeys.yaml.
type APIKeyEntry struct {
	// KeyHash is the bcrypt hash of the key. An entry that has only this is
	// found by comparing a presented key against the hash, which costs a
	// bcrypt computation, until the key has been presented once.
	KeyHash string `yaml:"key_hash"`
	// KeySHA256 is the SHA-256 of the key as 64 hex characters. An entry that
	// has it is found by a table lookup and never compared with bcrypt. It is
	// meant for randomly generated keys only: unlike bcrypt, SHA-256 does not
	// slow down guessing a weak key from a leaked file.
	KeySHA256 string   `yaml:"key_sha256"`
	UserID    string   `yaml:"user_id"`
	CompanyID string   `yaml:"company_id"`
	Plan      string   `yaml:"plan"`
	Roles     []string `yaml:"roles"`
	CallerID  string   `yaml:"caller_id"`
}

// grantKeyDomain separates the grant key of an entry from any other use of
// its hash.
const grantKeyDomain = "toolmesh grant key\x00"

// GrantKey identifies the entry for binding grants of kits to it, derived
// from its key_sha256 or, without one, its key_hash, both unique per entry.
// It does not reveal either. Changing the entry's hash changes the id, which
// ends the grants bound to it.
func (e *APIKeyEntry) GrantKey() string {
	source := strings.ToLower(strings.TrimSpace(e.KeySHA256))
	if source == "" {
		source = e.KeyHash
	}
	sum := sha256.Sum256([]byte(grantKeyDomain + source))
	return "key-" + hex.EncodeToString(sum[:8])
}

// KeySHA256Sums reads the apikeys file at path and returns the key_sha256 of
// each entry that has one, in lower case, mapped to a description of the
// entry. A file that does not exist yields none.
func KeySHA256Sums(path string) (map[string]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path from trusted config
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read apikeys config: %w", err)
	}
	var cfg APIKeysConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse apikeys config: %w", err)
	}
	return keySHA256Sums(cfg.Keys, path), nil
}

// keySHA256Sums maps the key_sha256 of each entry that has one, in lower
// case, to a description of the entry in source.
func keySHA256Sums(keys []APIKeyEntry, source string) map[string]string {
	out := make(map[string]string, len(keys))
	for i, e := range keys {
		if sum := normalizedSHA256(e); sum != "" {
			out[sum] = fmt.Sprintf("key %d (user_id %q) of %s", i+1, e.UserID, source)
		}
	}
	return out
}

// normalizedSHA256 returns the entry's key_sha256 in the form the index and
// the comparisons use.
func normalizedSHA256(e APIKeyEntry) string {
	return strings.ToLower(strings.TrimSpace(e.KeySHA256))
}

// APIKeysConfig is the top-level structure of apikeys.yaml.
type APIKeysConfig struct {
	Keys []APIKeyEntry `yaml:"keys"`
}

// NewAPIKey returns a new random API key and its SHA-256 for the key_sha256
// of an entry. The prefix keeps it from looking like an access token.
func NewAPIKey() (key, keySHA256 string, err error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", "", fmt.Errorf("read random bytes: %w", err)
	}
	key = "tm_" + hex.EncodeToString(random)
	sum := sha256.Sum256([]byte(key))
	return key, hex.EncodeToString(sum[:]), nil
}

// APIKeySummary says how the keys of a loaded apikeys.yaml are found.
type APIKeySummary struct {
	// Indexed counts the entries with a key_sha256.
	Indexed int
	// BcryptOnly counts the entries with only a key_hash.
	BcryptOnly int
	// Unusable names the entries (by user_id) that have neither a key_sha256
	// nor a key_hash bcrypt can work on. No key matches them.
	Unusable []string
	// UnusableAt holds the positions of these entries in the list.
	UnusableAt []int
}

// apiKeyScanConcurrency is how many requests at a time may be compared with
// bcrypt against the entries that are not in the index yet. A bearer
// credential costs nothing to send, so the requests that need such a
// comparison get a queue of their own and at most this many of the
// comparison slots. Whatever arrives on the bearer path, it cannot fill the
// queue the password login waits in.
const apiKeyScanConcurrency = 1

// indexKey addresses an entry in the in-memory index of an APIKeyStore.
type indexKey [sha256.Size]byte

// APIKeyStore manages API key authentication from apikeys.yaml.
//
// A presented key is found through an index over SHA-256 digests, not by
// comparing it with bcrypt against every entry: the cost of rejecting a value
// that is no key must not grow with the number of keys, or anyone who can
// send a bearer credential decides how much CPU the server spends.
//
// The index holds the entries that carry a key_sha256 from the start. An
// entry with only a bcrypt key_hash cannot be put there when the file is
// loaded, because the hash does not reveal the key. It joins the index the
// first time its key is presented and verified with bcrypt; from then on it
// is found like the others. Until then it is one of the unseen entries, the
// only ones a bcrypt comparison is still spent on. An entry whose key is
// never presented stays unseen: a key nobody uses, or a second entry for a
// key that an earlier entry already matches.
type APIKeyStore struct {
	keys    []APIKeyEntry
	summary APIKeySummary

	// limiter is the bound on bcrypt comparisons that the whole process
	// shares. scans admits apiKeyScanConcurrency requests at a time to it and
	// is where the others wait; it exists only together with limiter.
	limiter *CompareLimiter
	scans   *CompareLimiter

	// compare is bcrypt.CompareHashAndPassword; a field so tests can observe
	// how many comparisons a lookup costs.
	compare func(hashedKey, key []byte) error

	// secret keys the index for this process. Entries are addressed by
	// HMAC(secret, SHA-256(key)) rather than by the plain digest, so that
	// nobody outside can compute where a value lands in the table, and the
	// table does not hold plain digests of keys that were protected by bcrypt
	// on disk.
	secret [sha256.Size]byte

	mu     sync.RWMutex
	index  map[indexKey]int // position in keys
	unseen []int            // positions in keys

	// problems lists what in the file is most likely a mistake, although it
	// loads (see Problems).
	problems []EntryProblem
}

// NewAPIKeyStore loads API keys from a YAML file. Returns nil if the file
// doesn't exist. limiter bounds the bcrypt comparisons for entries without a
// key_sha256; nil leaves them unbounded.
func NewAPIKeyStore(path string, limiter *CompareLimiter) (*APIKeyStore, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path from trusted config
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read apikeys config: %w", err)
	}
	return ParseAPIKeyStore(data, limiter)
}

// apiKeysFile is APIKeysConfig with the list as a pointer, so that a document
// without a keys key can be told from one with an empty list.
type apiKeysFile struct {
	Keys *[]APIKeyEntry `yaml:"keys"`
}

// ParseAPIKeyStore builds an APIKeyStore from the contents of an apikeys.yaml,
// as NewAPIKeyStore does from the file.
func ParseAPIKeyStore(data []byte, limiter *CompareLimiter) (*APIKeyStore, error) {
	store, refused, err := CheckAPIKeys(data, limiter)
	if err != nil {
		return nil, err
	}
	if len(refused) > 0 {
		return nil, errors.New(refused[0].Text)
	}
	return store, nil
}

// CheckAPIKeys is ParseAPIKeyStore for a report about the file: it returns
// every entry the server refuses the file for, not the first only, next to a
// store without these entries in its index. Such a store is in force nowhere.
func CheckAPIKeys(data []byte, limiter *CompareLimiter) (store *APIKeyStore, refused []EntryProblem, err error) {
	var file apiKeysFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, nil, fmt.Errorf("parse apikeys config: %w", err)
	}
	var keys []APIKeyEntry
	var problems []EntryProblem
	if file.Keys == nil {
		problems = append(problems, EntryProblem{Index: -1, Text: "the file has no keys list"})
	} else {
		keys = *file.Keys
	}
	store, refused, err = newAPIKeyStore(keys, limiter)
	if err != nil {
		return nil, nil, err
	}
	store.problems = problems
	return store, refused, nil
}

// Problems reports what in the loaded file is most likely a mistake although
// it loads: no keys list at all (an empty file, or a misspelled key). A
// reload of apikeys.yaml while ToolMesh runs refuses such a file and keeps
// the keys in force; at startup it is logged.
func (s *APIKeyStore) Problems() []string {
	return problemTexts(s.EntryProblems())
}

// EntryProblems returns the Problems with the entries they are about.
func (s *APIKeyStore) EntryProblems() []EntryProblem {
	if s == nil {
		return nil
	}
	return slices.Clone(s.problems)
}

// Count returns how many entries the store holds.
func (s *APIKeyStore) Count() int {
	if s == nil {
		return 0
	}
	return len(s.keys)
}

// SHA256Sums returns the key_sha256 of each loaded entry that has one, in
// lower case, mapped to a description of the entry. Entries known only by a
// bcrypt key_hash have none.
func (s *APIKeyStore) SHA256Sums() map[string]string {
	if s == nil {
		return nil
	}
	return keySHA256Sums(s.keys, "apikeys.yaml")
}

// Diff compares the entries of s with those of next and returns the entries
// next adds and removes, each as its user_id (with its caller_id, when it has
// one), sorted. An entry is the same when its key hash is, so a changed key
// shows as one removed and one added. A nil store holds no entries.
func (s *APIKeyStore) Diff(next *APIKeyStore) (added, removed []string) {
	ids := func(st *APIKeyStore) map[string]string {
		out := make(map[string]string)
		if st == nil {
			return out
		}
		for i := range st.keys {
			e := &st.keys[i]
			label := e.UserID
			if e.CallerID != "" {
				label += " (caller_id " + e.CallerID + ")"
			}
			out[e.GrantKey()] = label
		}
		return out
	}
	before, after := ids(s), ids(next)
	for id, label := range after {
		if _, ok := before[id]; !ok {
			added = append(added, label)
		}
	}
	for id, label := range before {
		if _, ok := after[id]; !ok {
			removed = append(removed, label)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

// newAPIKeyStore builds the store and its index over keys, without the
// entries it returns as refused.
func newAPIKeyStore(keys []APIKeyEntry, limiter *CompareLimiter) (store *APIKeyStore, refused []EntryProblem, err error) {
	store = &APIKeyStore{
		keys:    keys,
		limiter: limiter,
		compare: bcrypt.CompareHashAndPassword,
		index:   make(map[indexKey]int, len(keys)),
	}
	if limiter != nil {
		store.scans = NewCompareLimiter(apiKeyScanConcurrency)
	}
	if _, err := rand.Read(store.secret[:]); err != nil {
		return nil, nil, fmt.Errorf("prepare apikeys index: %w", err)
	}
	refuse := func(i int, format string, args ...any) {
		refused = append(refused, EntryProblem{Index: i, Text: fmt.Sprintf(format, args...)})
	}

	for i := range store.keys {
		entry := &store.keys[i]
		switch digest := strings.ToLower(strings.TrimSpace(entry.KeySHA256)); {
		case digest != "":
			// A key_sha256 that cannot be read stops the server: the entry
			// would silently never match, and the operator who added the
			// field meant it to.
			raw, err := hex.DecodeString(digest)
			if err != nil || len(raw) != sha256.Size {
				refuse(i, "apikeys config: key %d (user_id %q): key_sha256 must be the SHA-256 of the key as %d hex characters", i+1, entry.UserID, 2*sha256.Size)
				continue
			}
			at := store.keyed(raw)
			if other, dup := store.index[at]; dup {
				refuse(i, "apikeys config: key %d (user_id %q) has the same key_sha256 as key %d (user_id %q)", i+1, entry.UserID, other+1, store.keys[other].UserID)
				continue
			}
			store.index[at] = i
			store.summary.Indexed++
		case usableHash(entry.KeyHash):
			store.unseen = append(store.unseen, i)
			store.summary.BcryptOnly++
		default:
			store.summary.Unusable = append(store.summary.Unusable, entry.UserID)
			store.summary.UnusableAt = append(store.summary.UnusableAt, i)
		}
	}
	return store, refused, nil
}

// Summary reports how the loaded keys are found, as they were at load time.
func (s *APIKeyStore) Summary() APIKeySummary {
	return s.summary
}

// Find returns the entry for key if the index has it. It never runs a bcrypt
// comparison and does no I/O, so its cost does not depend on whether key is a
// key at all. A nil result does not rule out an entry that has not been seen
// yet; that is what Verify is for.
func (s *APIKeyStore) Find(key string) *APIKeyEntry {
	return s.lookup(s.indexKeyOf(key))
}

// Verify compares key with bcrypt against the entries that are not in the
// index yet: those with only a key_hash whose key has not been presented
// since the file was loaded. A match puts the entry into the index, so the
// comparison is not repeated for that key. Once every such entry has been
// seen, Verify compares nothing.
//
// It returns (nil, nil) if no entry matches, and an error if the comparisons
// could not be run (see CompareLimiter.Do); in that case key was not checked
// against every entry and the caller must not treat it as rejected.
//
// Requests are admitted to the comparisons one at a time, and the others wait
// in a queue of their own (see apiKeyScanConcurrency). A request that is
// admitted takes one slot of the shared limiter per comparison, and all its
// waits for those slots together are held to what a single comparison may
// wait.
//
// An entry is bound to the key that first matched it. That changes nothing
// for keys shorter than 72 bytes, which bcrypt matches exactly. bcrypt reads
// only the first 72 bytes, so several longer values can match one hash; of
// those only the first one presented is accepted from then on.
func (s *APIKeyStore) Verify(ctx context.Context, key string) (*APIKeyEntry, error) {
	at := s.indexKeyOf(key)
	if entry := s.lookup(at); entry != nil {
		return entry, nil
	}
	if len(s.unseenEntries()) == 0 {
		return nil, nil
	}

	var (
		entry   *APIKeyEntry
		scanErr error
	)
	if err := s.scans.Do(ctx, func() { entry, scanErr = s.scan(ctx, key, at) }); err != nil {
		return nil, err
	}
	return entry, scanErr
}

// scan compares key against the unseen entries in file order.
func (s *APIKeyStore) scan(ctx context.Context, key string, at indexKey) (*APIKeyEntry, error) {
	var allowance time.Duration
	if s.limiter != nil {
		allowance = s.limiter.maxWait
	}
	unseen := s.unseenEntries()
	for n := 0; ; n++ {
		// The index is asked before every comparison: a request that was
		// admitted earlier may have verified the same key in the meantime.
		if entry := s.lookup(at); entry != nil {
			return entry, nil
		}
		if n == len(unseen) {
			return nil, nil
		}
		i := unseen[n]
		var mismatch error
		waited, err := s.limiter.do(ctx, allowance, func() {
			mismatch = s.compare([]byte(s.keys[i].KeyHash), []byte(key))
		})
		if err != nil {
			return nil, err
		}
		allowance -= waited
		if mismatch == nil {
			return s.remember(i, at), nil
		}
	}
}

func (s *APIKeyStore) lookup(at indexKey) *APIKeyEntry {
	s.mu.RLock()
	i, ok := s.index[at]
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	return &s.keys[i]
}

// NeedsComparison reports whether Verify would compare an unknown value with
// bcrypt: whether any key_hash-only entry has not been seen since startup.
func (s *APIKeyStore) NeedsComparison() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.unseen) > 0
}

func (s *APIKeyStore) unseenEntries() []int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.unseen)
}

// remember puts the entry at position i into the index under at and returns
// it. If another key was remembered for the entry in the meantime, that one
// stays and the result is nil.
func (s *APIKeyStore) remember(i int, at indexKey) *APIKeyEntry {
	s.mu.Lock()
	defer s.mu.Unlock()

	if known, ok := s.index[at]; ok {
		return &s.keys[known]
	}
	pos := slices.Index(s.unseen, i)
	if pos < 0 {
		return nil
	}
	s.unseen = slices.Delete(s.unseen, pos, pos+1)
	s.index[at] = i
	return &s.keys[i]
}

func (s *APIKeyStore) indexKeyOf(key string) indexKey {
	digest := sha256.Sum256([]byte(key))
	return s.keyed(digest[:])
}

func (s *APIKeyStore) keyed(digest []byte) indexKey {
	mac := hmac.New(sha256.New, s.secret[:])
	mac.Write(digest)
	var at indexKey
	mac.Sum(at[:0])
	return at
}
