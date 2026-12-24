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
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// fileState is the structure serialized to disk.
type fileState struct {
	Clients       map[string]*OAuthClient `json:"clients"`
	AccessTokens  map[string]*TokenInfo   `json:"access_tokens,omitempty"`
	RefreshTokens map[string]*TokenInfo   `json:"refresh_tokens,omitempty"`
	// Removed holds the removals another store may not know about: the
	// kind followed by the token, and the time the entry expires (see
	// removals).
	Removed map[string]time.Time `json:"removed,omitempty"`
}

// FileTokenStore implements TokenStore backed by a JSON file on disk.
// All state is kept in-memory for fast access and persisted atomically
// on every mutation (write to .tmp, then rename).
type FileTokenStore struct {
	mu            sync.Mutex
	dataDir       string
	clients       map[string]*OAuthClient
	authCodes     map[string]*AuthCode
	accessTokens  map[string]*TokenInfo
	refreshTokens map[string]*TokenInfo
	// refreshByAccess names the refresh token issued together with an
	// access token, so that RefreshTokenOf looks the pair up instead of
	// walking every refresh token while it holds mu.
	refreshByAccess map[string]string

	// removed remembers removals another store may not know about. It is
	// persisted with the state and has a lock of its own.
	removed *removals
}

// NewFileTokenStore creates a new file-backed token store. It creates the
// data directory if needed and restores any previously persisted state.
func NewFileTokenStore(dataDir string) (*FileTokenStore, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	s := &FileTokenStore{
		dataDir:         dataDir,
		clients:         make(map[string]*OAuthClient),
		authCodes:       make(map[string]*AuthCode),
		accessTokens:    make(map[string]*TokenInfo),
		refreshTokens:   make(map[string]*TokenInfo),
		refreshByAccess: make(map[string]string),
		removed:         newRemovals(),
	}

	if err := s.loadState(); err != nil {
		slog.Warn("failed to load persisted OAuth state", "error", err)
	}

	return s, nil
}

// StateFileName is the file in the data directory that a FileTokenStore keeps
// OAuth clients and tokens in.
const StateFileName = "oauth-state.json"

func (s *FileTokenStore) statePath() string {
	return filepath.Join(s.dataDir, StateFileName)
}

// loadState reads persisted state from disk and filters expired entries.
func (s *FileTokenStore) loadState() error {
	data, err := os.ReadFile(s.statePath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}

	var state fileState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("parse oauth state: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()

	if state.Clients != nil {
		restored := 0
		for k, v := range state.Clients {
			if !v.Expired(now) {
				s.clients[k] = v
				restored++
			}
		}
		slog.Info("restored registered OAuth clients from disk", "count", restored)
	}

	if state.AccessTokens != nil {
		restored := 0
		for k, v := range state.AccessTokens {
			if v.ExpiresAt.After(now) {
				s.accessTokens[k] = v
				restored++
			}
		}
		if restored > 0 {
			slog.Info("restored valid access tokens from disk", "count", restored)
		}
	}

	if state.RefreshTokens != nil {
		restored := 0
		for k, v := range state.RefreshTokens {
			if v.RefreshExpiry().After(now) {
				s.refreshTokens[k] = v
				if v.AccessToken != "" {
					s.refreshByAccess[v.AccessToken] = k
				}
				restored++
			}
		}
		if restored > 0 {
			slog.Info("restored valid refresh tokens from disk", "count", restored)
		}
	}

	s.removed.load(state.Removed, now)

	return nil
}

// saveState persists clients and tokens to disk atomically.
// Must be called with s.mu held.
func (s *FileTokenStore) saveState() {
	state := fileState{
		Clients:       s.clients,
		AccessTokens:  s.accessTokens,
		RefreshTokens: s.refreshTokens,
		Removed:       s.removed.snapshot(),
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		slog.Warn("failed to marshal OAuth state", "error", err)
		return
	}

	tmpPath := s.statePath() + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		slog.Warn("failed to write OAuth state", "error", err)
		return
	}
	if err := os.Rename(tmpPath, s.statePath()); err != nil {
		slog.Warn("failed to rename OAuth state file", "error", err)
	}
}

// persist writes the state to disk.
func (s *FileTokenStore) persist() {
	s.mu.Lock()
	s.saveState()
	s.mu.Unlock()
}

// SaveClient stores an OAuth client registration.
func (s *FileTokenStore) SaveClient(_ context.Context, c *OAuthClient) error {
	s.mu.Lock()
	s.clients[c.ClientID] = c
	s.saveState()
	s.mu.Unlock()
	return nil
}

// GetClient retrieves an OAuth client by its client ID. An expired client is
// not found, even before Cleanup has removed it.
func (s *FileTokenStore) GetClient(_ context.Context, clientID string) (*OAuthClient, error) {
	s.mu.Lock()
	c, ok := s.clients[clientID]
	s.mu.Unlock()
	if !ok || c.Expired(time.Now()) {
		return nil, ErrNotFound
	}
	return c, nil
}

// SaveAuthCode stores an authorization code (in-memory only, short-lived).
func (s *FileTokenStore) SaveAuthCode(_ context.Context, ac *AuthCode) error {
	s.mu.Lock()
	s.authCodes[ac.Code] = ac
	s.mu.Unlock()
	return nil
}

// ConsumeAuthCode atomically retrieves and deletes an authorization code.
func (s *FileTokenStore) ConsumeAuthCode(_ context.Context, code string) (*AuthCode, error) {
	ac := s.removeCode(code, false)
	if ac == nil {
		return nil, ErrNotFound
	}
	return ac, nil
}

// removeCode removes an authorization code and returns it, or nil when it
// was not stored. With remember the removal is remembered in the same step
// (see removeAccess).
func (s *FileTokenStore) removeCode(code string, remember bool) *AuthCode {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, ok := s.authCodes[code]
	if !ok {
		return nil
	}
	delete(s.authCodes, code)
	if remember && s.removed.mark(removedCode, code, ac.ExpiresAt, time.Now()) {
		s.saveState()
	}
	return ac
}

// SaveToken stores an access token.
func (s *FileTokenStore) SaveToken(_ context.Context, ti *TokenInfo) error {
	s.mu.Lock()
	s.accessTokens[ti.AccessToken] = ti
	s.saveState()
	s.mu.Unlock()
	return nil
}

// GetToken retrieves token information by access token.
func (s *FileTokenStore) GetToken(_ context.Context, accessToken string) (*TokenInfo, error) {
	s.mu.Lock()
	ti, ok := s.accessTokens[accessToken]
	if ok && ti.ExpiresAt.Before(time.Now()) {
		delete(s.accessTokens, accessToken)
		s.saveState()
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		return nil, ErrNotFound
	}
	return ti, nil
}

// RefreshTokenOf implements PairLookup: it returns the refresh token issued
// together with accessToken, whether or not the access token is still
// stored, or ErrNotFound.
func (s *FileTokenStore) RefreshTokenOf(_ context.Context, accessToken string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ti, ok := s.accessTokens[accessToken]; ok && ti.RefreshToken != "" {
		return ti.RefreshToken, nil
	}
	if rt, ok := s.refreshByAccess[accessToken]; ok {
		return rt, nil
	}
	return "", ErrNotFound
}

// Holds implements TokenHolder: it reports whether token is an access or
// refresh token stored here, or the access token of a stored refresh
// token. It costs a lookup in memory.
func (s *FileTokenStore) Holds(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accessTokens[token]; ok {
		return true
	}
	if _, ok := s.refreshTokens[token]; ok {
		return true
	}
	_, ok := s.refreshByAccess[token]
	return ok
}

// putRefreshLocked stores the refresh token of ti and records which access
// token it was issued with. Callers must hold s.mu.
func (s *FileTokenStore) putRefreshLocked(ti *TokenInfo) {
	s.dropRefreshLocked(ti.RefreshToken)
	s.refreshTokens[ti.RefreshToken] = ti
	if ti.AccessToken != "" {
		s.refreshByAccess[ti.AccessToken] = ti.RefreshToken
	}
}

// dropRefreshLocked removes the refresh token rt together with its entry in
// refreshByAccess and returns its record, or nil when it is not stored.
// Callers must hold s.mu.
func (s *FileTokenStore) dropRefreshLocked(rt string) *TokenInfo {
	ti, ok := s.refreshTokens[rt]
	if !ok {
		return nil
	}
	delete(s.refreshTokens, rt)
	if s.refreshByAccess[ti.AccessToken] == rt {
		delete(s.refreshByAccess, ti.AccessToken)
	}
	return ti
}

// DeleteToken removes an access token from the store.
func (s *FileTokenStore) DeleteToken(_ context.Context, accessToken string) error {
	s.removeAccess(accessToken, false)
	return nil
}

// removeAccess removes an access token and returns its record, or nil when
// it was not stored. With remember, the removal is remembered in the same
// step and the same write to disk. There is no moment at which the token is gone and its removal is not on record yet,
// for another request or for a crash to fall into.
func (s *FileTokenStore) removeAccess(accessToken string, remember bool) *TokenInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	ti := s.accessTokens[accessToken]
	if ti == nil {
		return nil
	}
	delete(s.accessTokens, accessToken)
	if remember {
		s.removed.mark(removedAccess, accessToken, ti.ExpiresAt, time.Now())
	}
	s.saveState()
	return ti
}

// SaveRefreshToken stores a refresh token.
func (s *FileTokenStore) SaveRefreshToken(_ context.Context, ti *TokenInfo) error {
	s.mu.Lock()
	s.putRefreshLocked(ti)
	s.saveState()
	s.mu.Unlock()
	return nil
}

// ConsumeRefreshToken atomically retrieves and deletes a refresh token.
func (s *FileTokenStore) ConsumeRefreshToken(_ context.Context, refreshToken string) (*TokenInfo, error) {
	ti := s.removeRefresh(refreshToken, false)
	if ti == nil {
		return nil, ErrNotFound
	}
	return ti, nil
}

// removeRefresh removes a refresh token and returns its record, or nil
// when it was not stored. The removal is remembered as removeAccess says.
func (s *FileTokenStore) removeRefresh(refreshToken string, remember bool) *TokenInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	ti := s.dropRefreshLocked(refreshToken)
	if ti == nil {
		return nil
	}
	if remember {
		s.removed.mark(removedRefresh, refreshToken, ti.RefreshExpiry(), time.Now())
	}
	s.saveState()
	return ti
}

// markRemoved remembers until the time until that the entry of the given
// kind was deleted or consumed here while another store could not be told.
func (s *FileTokenStore) markRemoved(kind removedKind, token string, until time.Time) {
	if s.removed.mark(kind, token, until, time.Now()) {
		s.persist()
	}
}

// isRemoved reports whether a removal of the entry is remembered. It does
// not wait for the store's lock.
func (s *FileTokenStore) isRemoved(kind removedKind, token string) bool {
	return s.removed.has(kind, token, time.Now())
}

// copyTo writes the clients, codes and tokens the store holds to dst, and
// stops at the first one dst does not take. An entry that expired is not
// copied, and a token that another instance revoked or used is dropped here
// as well.
//
// Requests may go on while it runs. An entry that one of them removes just
// when it is copied may reach dst after its removal did: the removal is then
// carried out there once more.
func (s *FileTokenStore) copyTo(ctx context.Context, dst TokenStore) error {
	s.mu.Lock()
	now := time.Now()
	clients := make([]*OAuthClient, 0, len(s.clients))
	for _, c := range s.clients {
		if !c.Expired(now) {
			clients = append(clients, c)
		}
	}
	codes := slices.Collect(maps.Keys(s.authCodes))
	tokens := slices.Collect(maps.Keys(s.accessTokens))
	refreshTokens := slices.Collect(maps.Keys(s.refreshTokens))
	s.mu.Unlock()

	for _, c := range clients {
		if err := dst.SaveClient(ctx, c); err != nil {
			return err
		}
	}
	for _, e := range []struct {
		kind removedKind
		keys []string
	}{{removedCode, codes}, {removedAccess, tokens}, {removedRefresh, refreshTokens}} {
		for _, key := range e.keys {
			if err := s.copyEntry(ctx, dst, e.kind, key); err != nil {
				return err
			}
		}
	}
	slog.Info("file store copied to the primary store", "clients", len(clients), "codes", len(codes),
		"access_tokens", len(tokens), "refresh_tokens", len(refreshTokens))
	return nil
}

// copyEntry writes one code or token to dst, unless it is gone or expired.
func (s *FileTokenStore) copyEntry(ctx context.Context, dst TokenStore, kind removedKind, key string) error {
	save, expires := s.entry(kind, key)
	if save == nil || !expires.After(time.Now()) {
		return nil
	}
	err := save(ctx, dst)
	switch {
	case errors.Is(err, errRemoved):
		s.drop(kind, key)
		return nil
	case err != nil:
		return err
	}
	if held, _ := s.entry(kind, key); held == nil {
		s.removed.again(kind, key, expires, time.Now())
		if err = applyRemoval(ctx, dst, kind, key); err == nil {
			s.removed.setApplied(kind, key, time.Now())
		}
	}
	return err
}

// entry looks up a code or token. It returns a function that saves the entry
// to another store, nil when it is not held, and the time it expires.
func (s *FileTokenStore) entry(kind removedKind, key string) (save func(context.Context, TokenStore) error, expires time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch kind {
	case removedCode:
		if ac := s.authCodes[key]; ac != nil {
			return func(ctx context.Context, dst TokenStore) error { return dst.SaveAuthCode(ctx, ac) }, ac.ExpiresAt
		}
	case removedAccess:
		if ti := s.accessTokens[key]; ti != nil {
			return func(ctx context.Context, dst TokenStore) error { return dst.SaveToken(ctx, ti) }, ti.ExpiresAt
		}
	case removedRefresh:
		if ti := s.refreshTokens[key]; ti != nil {
			return func(ctx context.Context, dst TokenStore) error { return dst.SaveRefreshToken(ctx, ti) }, ti.RefreshExpiry()
		}
	}
	return nil, time.Time{}
}

// drop removes an entry that another instance removed before.
func (s *FileTokenStore) drop(kind removedKind, key string) {
	switch kind {
	case removedAccess:
		s.removeAccess(key, false)
	case removedRefresh:
		s.removeRefresh(key, false)
	case removedCode:
		s.removeCode(key, false)
	}
}

// applyRemovals removes from dst every entry whose removal dst has not been
// told about. It stops at the first
// entry dst cannot be told about: dst is unreachable then, and every
// further attempt would wait for it again. The removals stay remembered for
// a while after dst was told (removalGrace).
func (s *FileTokenStore) applyRemovals(ctx context.Context, dst TokenStore) {
	for _, r := range s.removed.pendingList() {
		if err := applyRemoval(ctx, dst, r.kind, r.token); err != nil {
			slog.Warn("failed to apply a removal to the primary store", "kind", strings.TrimSuffix(string(r.kind), ":"), "error", err)
			return
		}
		s.removed.setApplied(r.kind, r.token, time.Now())
	}
}

// applyRemoval removes one entry from dst; one that dst does not hold is as
// good.
func applyRemoval(ctx context.Context, dst TokenStore, kind removedKind, key string) error {
	var err error
	switch kind {
	case removedAccess:
		err = dst.DeleteToken(ctx, key)
	case removedRefresh:
		_, err = dst.ConsumeRefreshToken(ctx, key)
	case removedCode:
		_, err = dst.ConsumeAuthCode(ctx, key)
	}
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// Cleanup periodically removes expired entries. Run as a goroutine.
func (s *FileTokenStore) Cleanup(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.removeExpired(time.Now())
		}
	}
}

// removeExpired drops every entry that has expired at now and persists the
// result when anything that is persisted went away.
func (s *FileTokenStore) removeExpired(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dirty := false

	for k, v := range s.clients {
		if v.Expired(now) {
			delete(s.clients, k)
			dirty = true
		}
	}
	for k, v := range s.authCodes {
		if v.ExpiresAt.Before(now) {
			delete(s.authCodes, k)
		}
	}
	for k, v := range s.accessTokens {
		if v.ExpiresAt.Before(now) {
			delete(s.accessTokens, k)
			dirty = true
		}
	}
	for k, v := range s.refreshTokens {
		if v.RefreshExpiry().Before(now) {
			s.dropRefreshLocked(k)
			dirty = true
		}
	}
	if s.removed.expire(now) {
		dirty = true
	}

	if dirty {
		s.saveState()
	}
}
