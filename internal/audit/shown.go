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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Redacted stands for the value of an argument whose name says that it holds
// a secret.
const Redacted = "[REDACTED]"

// ElidedKey is the member of an object that stands for the members left out.
const ElidedKey = "…"

// ParamLimit bounds what ShownParams keeps of the arguments of a call.
type ParamLimit struct {
	Text   int // bytes of one text
	Total  int // bytes of all names and texts together
	Values int // number of values, those of nested objects and lists included
}

// The limits of the arguments in an audit entry. A denied call did nothing,
// so its entry keeps less: a caller without any right decides how many of
// them there are.
var (
	EntryParams  = ParamLimit{Text: 4 << 10, Total: 64 << 10, Values: 2000}
	DeniedParams = ParamLimit{Text: 512, Total: 4 << 10, Values: 100}
)

// maxParamDepth is how many levels ShownParams descends.
const maxParamDepth = 64

// secretName matches the names of arguments that hold a secret, in the form
// nameWords gives them.
var secretName = regexp.MustCompile(`(^|_)(passwords?|passwd|passphrase|pwd|secrets?|credentials?|authorization|cookies?|(api|private|secret|access|signing|encryption)_?keys?|[a-z]*tokens?)$`)

// cursorName matches names that end like a secret and hold none: the
// position in a listing, and counts of tokens.
var cursorName = regexp.MustCompile(`(^|_)((page|next|continuation|sync|start|starting|resume|delta|max|min|num|prompt|completion|output|input|total|stop)_?tokens?|(max|total)_[a-z_]*tokens)$`)

// camelHump is the place in a name where camel case starts a new word.
var camelHump = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// SecretName reports whether an argument of this name holds a secret, going
// by its last words: password, new_password, clientSecret, x-api-key.
func SecretName(name string) bool {
	if len(name) > 256 {
		name = name[len(name)-256:]
	}
	name = strings.ToLower(camelHump.ReplaceAllString(name, "${1}_$2"))
	name = strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '.' {
			return '_'
		}
		return r
	}, name)
	return secretName.MatchString(name) && !cursorName.MatchString(name)
}

// ShownParams is the arguments of a call as the audit trail and every other
// place shows them: the value of a name that says secret is Redacted on
// every level, a long text is cut to its start, its size and its SHA-256
// digest, and values past the limit are replaced by a note. The copy is a
// map of its own also when params is empty: a policy that changes the
// call's arguments in place does not change the copy.
func ShownParams(params map[string]any, limit ParamLimit) map[string]any {
	if params == nil {
		return nil
	}
	s := &shower{limit: limit, values: limit.Values, bytes: limit.Total}
	return s.object(params, 0)
}

// shower copies arguments and counts what may still be kept.
type shower struct {
	limit         ParamLimit
	values, bytes int
}

// spent reports whether nothing more is kept.
func (s *shower) spent() bool { return s.values <= 0 || s.bytes <= 0 }

// elided is the note for n values left out.
func elided(n int) string { return fmt.Sprintf("… (%d more not listed)", n) }

// object copies the members of m in the order of their names.
func (s *shower) object(m map[string]any, depth int) map[string]any {
	out := make(map[string]any, min(len(m), max(s.values, 0)))
	for i, name := range slices.Sorted(maps.Keys(m)) {
		if s.spent() {
			out[ElidedKey] = elided(len(m) - i)
			break
		}
		shown := s.text(name)
		if v := m[name]; v != nil && v != "" && SecretName(name) {
			s.values--
			out[shown] = Redacted
		} else {
			out[shown] = s.value(v, depth+1)
		}
	}
	return out
}

// value copies one value.
func (s *shower) value(v any, depth int) any {
	s.values--
	if depth > maxParamDepth {
		return lossyTruncated
	}
	switch x := v.(type) {
	case string:
		return s.text(x)
	case json.Number:
		if len(x) <= 64 {
			s.bytes -= len(x)
			return x
		}
		return s.text(string(x))
	case map[string]any:
		return s.object(x, depth)
	case []any:
		out := make([]any, 0, min(len(x), max(s.values, 0)))
		for i, item := range x {
			if s.spent() {
				out = append(out, elided(len(x)-i))
				break
			}
			out = append(out, s.value(item, depth+1))
		}
		return out
	case nil, bool, int, int64, float64:
		s.bytes -= 8
		return x
	}
	// Arguments come from JSON and hold nothing else. What a program puts
	// there all the same is kept when it is small.
	b, err := json.Marshal(v)
	if err == nil && len(b) > s.limit.Text {
		return s.text(string(b))
	}
	s.bytes -= len(b)
	return v
}

// text cuts a text to the limit of one text and to what is left of all.
func (s *shower) text(text string) string {
	keep := min(s.limit.Text, max(s.bytes, 0))
	s.bytes -= min(len(text), s.limit.Text)
	return cutText(text, keep, true)
}

// cutText is text when it has at most keep bytes, and otherwise its start
// with a note on its size and, with digest set, on its SHA-256 digest.
func cutText(text string, keep int, digest bool) string {
	if len(text) <= keep {
		return text
	}
	cut := keep
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	note := fmt.Sprintf("… (%d bytes)", len(text))
	if digest {
		sum := sha256.Sum256([]byte(text))
		note = fmt.Sprintf("… (%d bytes, sha256 %s)", len(text), hex.EncodeToString(sum[:]))
	}
	return text[:cut] + note
}

// Limits of the other texts of an entry, in bytes, and of its metadata. A
// name may be a client_id that is a URL.
const (
	maxEntryName     = 2 << 10
	maxEntryError    = 4 << 10
	maxEntryMetadata = 64
	maxChildEvents   = 1000
)

// bounded is the entry with every text a caller or an API has a hand in cut
// to a size, so that no single entry fills the store. The arguments are
// bounded by who writes the entry, see ShownParams.
func (e AuditEntry) bounded() AuditEntry {
	for _, text := range []*string{&e.TraceID, &e.UserID, &e.CompanyID, &e.CallerID, &e.CallerName, &e.CallerClass, &e.Tool, &e.ToolAccess, &e.Backend} {
		*text = cutText(*text, maxEntryName, false)
	}
	e.Error = cutText(e.Error, maxEntryError, false)
	if len(e.Metadata) > 0 {
		metadata := make(map[string]string, min(len(e.Metadata), maxEntryMetadata+1))
		for i, key := range slices.Sorted(maps.Keys(e.Metadata)) {
			if i == maxEntryMetadata {
				metadata[ElidedKey] = elided(len(e.Metadata) - i)
				break
			}
			metadata[cutText(key, maxEntryName, false)] = cutText(e.Metadata[key], maxEntryError, false)
		}
		e.Metadata = metadata
	}
	if len(e.ChildEvents) > maxChildEvents {
		e.ChildEvents = e.ChildEvents[:maxChildEvents]
	}
	return e
}
