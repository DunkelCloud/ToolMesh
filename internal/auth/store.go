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

// Package auth provides OAuth token storage and user identity management.
package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// OAuthClient represents a registered OAuth 2.1 Dynamic Client.
type OAuthClient struct {
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret"`
	ClientName   string    `json:"client_name,omitempty"`
	RedirectURIs []string  `json:"redirect_uris"`
	CreatedAt    time.Time `json:"created_at"`
	// ExpiresAt is when the stores forget the client unless it is extended
	// first (see ExtendClient). Zero keeps it forever, as for clients that
	// were registered before clients expired.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Expired reports whether the client's lifetime has run out at now.
func (c *OAuthClient) Expired(now time.Time) bool {
	return !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt)
}

// ExtendClient sets the expiry of a registered client to until, or keeps the
// client forever when until is zero. Call it whenever the client obtains a
// token, so that only clients nobody uses run out. A client that is unknown
// or already expired returns ErrNotFound.
func ExtendClient(ctx context.Context, store TokenStore, clientID string, until time.Time) error {
	c, err := store.GetClient(ctx, clientID)
	if err != nil {
		return err
	}
	// The file store hands out its own record; change a copy.
	extended := *c
	extended.ExpiresAt = until
	return store.SaveClient(ctx, &extended)
}

// AuthCode represents a short-lived authorization code.
type AuthCode struct {
	Code          string    `json:"code"`
	ClientID      string    `json:"client_id"`
	RedirectURI   string    `json:"redirect_uri"`
	CodeChallenge string    `json:"code_challenge"`
	Scope         string    `json:"scope"`
	UserID        string    `json:"user_id"`
	CompanyID     string    `json:"company_id"`
	Plan          string    `json:"plan"`
	Roles         []string  `json:"roles"`
	ExpiresAt     time.Time `json:"expires_at"`
	// CredentialFP fingerprints the credential the user logged in with,
	// carried over into the tokens (see TokenInfo.CredentialFP).
	CredentialFP string `json:"credential_fp,omitempty"`
	// ClientName is the client_name of a client that is identified by a
	// client ID metadata document. No registration is stored for such a
	// client, so the code carries the name to the token. Empty for
	// registered clients, whose name is in their registration.
	ClientName string `json:"client_name,omitempty"`
}

// TokenInfo represents an access or refresh token with associated user data.
type TokenInfo struct {
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
	ClientID     string   `json:"client_id"`
	UserID       string   `json:"user_id"`
	CompanyID    string   `json:"company_id"`
	Plan         string   `json:"plan"`
	Roles        []string `json:"roles"`
	CallerID     string   `json:"caller_id,omitempty"`
	CallerName   string   `json:"caller_name,omitempty"`
	// GrantKey identifies the sign-in the token comes from, for a client
	// whose client_id is the URL of its metadata document. Every
	// installation of such a client has the same client_id, so grants of
	// kits are bound to the sign-in instead (userctx.UserContext.GrantKey).
	// It is carried over at every refresh. Empty for registered clients,
	// whose client_id belongs to one registration.
	GrantKey         string    `json:"grant_key,omitempty"`
	Scope            string    `json:"scope"`
	ExpiresAt        time.Time `json:"expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at,omitempty"`
	// CredentialFP fingerprints the credential the user logged in with.
	// When the credential changes, the tokens are no longer honored or
	// renewed. Empty for tokens issued before the field existed; such a
	// token is refused, and its user signs in again.
	CredentialFP string `json:"credential_fp,omitempty"`
}

// RefreshExpiry returns the effective expiry time for the refresh token.
// Falls back to ExpiresAt for backward compatibility with tokens that
// were created before RefreshExpiresAt was introduced.
func (ti *TokenInfo) RefreshExpiry() time.Time {
	if !ti.RefreshExpiresAt.IsZero() {
		return ti.RefreshExpiresAt
	}
	return ti.ExpiresAt
}

// PairLookup is implemented by token stores that can name the refresh token
// issued together with an access token even after the access token expired
// and was dropped. Revocation uses it, so revoking with an expired access
// token still ends the pair.
type PairLookup interface {
	RefreshTokenOf(ctx context.Context, accessToken string) (string, error)
}

// TokenHolder is implemented by token stores that can say, from memory and
// without asking another store, whether they hold a token. Revocation uses
// it to serve a real token also from an address whose requests are being
// limited.
type TokenHolder interface {
	Holds(token string) bool
}

// ErrNotFound is returned when a key does not exist in the store.
var ErrNotFound = errors.New("not found")

// TokenStore defines the interface for OAuth state persistence.
type TokenStore interface {
	SaveClient(ctx context.Context, c *OAuthClient) error
	GetClient(ctx context.Context, clientID string) (*OAuthClient, error)
	SaveAuthCode(ctx context.Context, ac *AuthCode) error
	ConsumeAuthCode(ctx context.Context, code string) (*AuthCode, error)
	SaveToken(ctx context.Context, ti *TokenInfo) error
	GetToken(ctx context.Context, accessToken string) (*TokenInfo, error)
	SaveRefreshToken(ctx context.Context, ti *TokenInfo) error
	ConsumeRefreshToken(ctx context.Context, refreshToken string) (*TokenInfo, error)
	DeleteToken(ctx context.Context, accessToken string) error
}

const (
	prefixClient  = "oauth:client:"
	prefixCode    = "oauth:code:"
	prefixToken   = "oauth:token:" //nolint:gosec // Redis key prefix, not a credential
	prefixRefresh = "oauth:refresh:"

	ttlAuthCode     = 5 * time.Minute
	ttlAccessToken  = 1 * time.Hour
	ttlRefreshToken = 7 * 24 * time.Hour
)

// removedPrefix starts what RedisTokenStore leaves in the place of a token or
// code that was revoked or used, for as long as the entry would have lived.
// Several instances share one Redis, and each has a file store with a copy
// of what it wrote: a key that is missing says nothing, since Redis may have
// lost it, and the instance goes on with its copy. This mark tells it that
// the entry is gone. The rest of the mark names the instance that left it.
const removedPrefix = "removed:"

// errRemoved is returned for an entry that was revoked or used, here or by
// another instance. It is an ErrNotFound.
var errRemoved = fmt.Errorf("%w: revoked or used", ErrNotFound)

// errRemovedHere is the errRemoved of an entry that this instance removed: by
// another request or by HybridTokenStore.reconcile a moment before, or by
// this very call, sent again because the answer to it was lost. What the
// file store holds decides which request gets the entry then.
var errRemovedHere = fmt.Errorf("%w by this instance", errRemoved)

// ErrUnavailable is returned for a token or code this instance does not hold
// while the store the instances share cannot be asked: whether it is valid
// is not known.
var ErrUnavailable = errors.New("the token store cannot be reached")

// removeScript puts the mark ARGV[1] in the place of an entry for the time
// the entry had left, and returns the entry; a mark that is there already is
// returned as it is. A Redis that is out of memory takes no mark: the entry
// goes all the same.
var removeScript = redis.NewScript(`
local val = redis.call("GET", KEYS[1])
if not val or string.sub(val, 1, 8) == "removed:" then
	return val
end
local ttl = redis.call("PTTL", KEYS[1])
local set = false
if ttl > 0 then
	set = redis.pcall("SET", KEYS[1], ARGV[1], "PX", ttl)
end
if not set or set.err then
	redis.call("DEL", KEYS[1])
end
return val
`)

// saveScript stores the entry ARGV[1] for ARGV[2] milliseconds, unless it was
// removed: an instance that starts copies its tokens back to Redis.
var saveScript = redis.NewScript(`
local val = redis.call("GET", KEYS[1])
if val and string.sub(val, 1, 8) == "removed:" then
	return 0
end
redis.call("SET", KEYS[1], ARGV[1], "PX", ARGV[2])
return 1
`)

// RedisTokenStore implements TokenStore backed by Redis.
type RedisTokenStore struct {
	rdb *redis.Client
	// mark is what this instance leaves in the place of an entry it removes.
	mark string
}

// remove takes the entry of key in one step, leaves a mark in its place and
// returns it. A key that does not exist is ErrNotFound, an entry that was
// removed before errRemoved, or errRemovedHere when this instance did it; a
// Redis that cannot be asked is an error of its own. They must stay apart: after an error Redis may still hold the entry,
// and a caller that takes it elsewhere has to remember that (see
// HybridTokenStore).
func (s *RedisTokenStore) remove(ctx context.Context, key string) (string, error) {
	val, err := removeScript.Run(ctx, s.rdb, []string{key}, s.mark).Text()
	switch {
	case errors.Is(err, redis.Nil):
		return "", ErrNotFound
	case err != nil:
		return "", err
	case val == s.mark:
		return "", errRemovedHere
	case strings.HasPrefix(val, removedPrefix):
		return "", errRemoved
	}
	return val, nil
}

// save stores value under key for ttl, or returns errRemoved when the entry
// was removed before.
func (s *RedisTokenStore) save(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	stored, err := saveScript.Run(ctx, s.rdb, []string{key}, value, max(ttl.Milliseconds(), 1)).Int()
	if err == nil && stored == 0 {
		return errRemoved
	}
	return err
}

// NewRedisTokenStore creates a new Redis-backed token store.
func NewRedisTokenStore(rdb *redis.Client) *RedisTokenStore {
	return &RedisTokenStore{rdb: rdb, mark: removedPrefix + rand.Text()}
}

// SaveClient stores an OAuth client registration in Redis. The key expires
// with the client; a client without ExpiresAt is kept.
func (s *RedisTokenStore) SaveClient(ctx context.Context, c *OAuthClient) error {
	var ttl time.Duration // 0: no expiry
	if !c.ExpiresAt.IsZero() {
		ttl = time.Until(c.ExpiresAt)
		if ttl <= 0 {
			// Already expired, as a warm-up from the file store may find it.
			return s.rdb.Del(ctx, prefixClient+c.ClientID).Err()
		}
	}
	data, err := json.Marshal(c) //nolint:gosec // G117: intentional — storing OAuth data in Redis
	if err != nil {
		return fmt.Errorf("marshal client: %w", err)
	}
	return s.rdb.Set(ctx, prefixClient+c.ClientID, data, ttl).Err()
}

// GetClient retrieves an OAuth client by its client ID.
func (s *RedisTokenStore) GetClient(ctx context.Context, clientID string) (*OAuthClient, error) {
	data, err := s.rdb.Get(ctx, prefixClient+clientID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get client: %w", err)
	}
	var c OAuthClient
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("unmarshal client: %w", err)
	}
	return &c, nil
}

// SaveAuthCode stores an authorization code with a short TTL.
func (s *RedisTokenStore) SaveAuthCode(ctx context.Context, ac *AuthCode) error {
	data, err := json.Marshal(ac)
	if err != nil {
		return fmt.Errorf("marshal auth code: %w", err)
	}
	return s.save(ctx, prefixCode+ac.Code, data, ttlAuthCode)
}

// ConsumeAuthCode atomically retrieves and deletes an authorization code.
func (s *RedisTokenStore) ConsumeAuthCode(ctx context.Context, code string) (*AuthCode, error) {
	raw, err := s.remove(ctx, prefixCode+code)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, err
		}
		return nil, fmt.Errorf("consume auth code: %w", err)
	}
	var ac AuthCode
	if err := json.Unmarshal([]byte(raw), &ac); err != nil {
		return nil, fmt.Errorf("unmarshal auth code: %w", err)
	}
	return &ac, nil
}

// SaveToken stores an access token with the configured TTL.
func (s *RedisTokenStore) SaveToken(ctx context.Context, ti *TokenInfo) error {
	data, err := json.Marshal(ti) //nolint:gosec // G117: intentional — storing OAuth data in Redis
	if err != nil {
		return fmt.Errorf("marshal token: %w", err)
	}
	return s.save(ctx, prefixToken+ti.AccessToken, data, ttlAccessToken)
}

// GetToken retrieves token information by access token.
func (s *RedisTokenStore) GetToken(ctx context.Context, accessToken string) (*TokenInfo, error) {
	data, err := s.rdb.Get(ctx, prefixToken+accessToken).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get token: %w", err)
	}
	if bytes.HasPrefix(data, []byte(removedPrefix)) {
		return nil, errRemoved
	}
	var ti TokenInfo
	if err := json.Unmarshal(data, &ti); err != nil {
		return nil, fmt.Errorf("unmarshal token: %w", err)
	}
	return &ti, nil
}

// DeleteToken removes an access token from the store.
func (s *RedisTokenStore) DeleteToken(ctx context.Context, accessToken string) error {
	_, err := s.remove(ctx, prefixToken+accessToken)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// SaveRefreshToken stores a refresh token. The key expires with the refresh
// token (see TokenInfo.RefreshExpiry), so that saving a record again, as the
// warm-up from the file store does after a restart, never extends its
// lifetime; a refresh token that has already expired is removed instead. A
// record without any expiry gets the default lifetime.
func (s *RedisTokenStore) SaveRefreshToken(ctx context.Context, ti *TokenInfo) error {
	ttl := ttlRefreshToken
	if expiry := ti.RefreshExpiry(); !expiry.IsZero() {
		ttl = time.Until(expiry)
		if ttl <= 0 {
			return s.rdb.Del(ctx, prefixRefresh+ti.RefreshToken).Err()
		}
	}
	data, err := json.Marshal(ti) //nolint:gosec // G117: intentional — storing OAuth data in Redis
	if err != nil {
		return fmt.Errorf("marshal refresh token: %w", err)
	}
	return s.save(ctx, prefixRefresh+ti.RefreshToken, data, ttl)
}

// ConsumeRefreshToken atomically retrieves and deletes a refresh token.
func (s *RedisTokenStore) ConsumeRefreshToken(ctx context.Context, refreshToken string) (*TokenInfo, error) {
	raw, err := s.remove(ctx, prefixRefresh+refreshToken)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, err
		}
		return nil, fmt.Errorf("consume refresh token: %w", err)
	}
	var ti TokenInfo
	if err := json.Unmarshal([]byte(raw), &ti); err != nil {
		return nil, fmt.Errorf("unmarshal refresh token: %w", err)
	}
	return &ti, nil
}
