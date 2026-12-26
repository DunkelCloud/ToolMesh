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

package dadl

import (
	"encoding/hex"
	"encoding/json"
	"html"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The search for credentials in an answer. Both sides come from outside:
// the answer from an API, and with a login or token request the credential
// too. The search therefore takes time in proportion to the length of the
// text, whatever the two hold, and compiles no pattern from them.
//
// Libraries that write JSON, HTML and URLs differ in what they escape and
// how: one escapes the slash, another the plus or the equals sign. The text
// is therefore searched as it is, and again with every escape of the three
// decoded, up to maxDecodings times, as a text may be escaped more than
// once: JSON in a JSON string, or a URL in the query of a URL.

// maxDecodings is how often the escapes of a text are decoded.
const maxDecodings = 4

// credNeedle is a text that stands for a credential.
type credNeedle struct {
	text string
	// digits is set for a needle of digits only: a longer number that
	// contains it is another number.
	digits bool
	// table is set for the hex digits of a credential, which are found in
	// either case and with a space between the bytes. It is the failure
	// table of the search by Knuth, Morris and Pratt.
	table []int
}

// needlesFor returns what to search for to find the credential v: v itself,
// what it reads when an escape-like part of it is decoded with the escapes
// of the text around it, and for spaces also the plus sign of a query.
func needlesFor(v string) []credNeedle {
	texts := []string{v}
	plain := v
	for range maxDecodings {
		plain = decodeEscapes(plain)
	}
	if len(plain) >= minSentCredential {
		texts = append(texts, plain)
	}
	for _, t := range texts {
		texts = append(texts, strings.ReplaceAll(t, " ", "+"))
	}
	slices.Sort(texts)
	var out []credNeedle
	for _, t := range slices.Compact(texts) {
		// The placeholder is no credential, also when a part of it is one.
		if !strings.Contains(RedactedPlaceholder, t) {
			out = append(out, credNeedle{text: t, digits: !strings.ContainsFunc(t, func(r rune) bool { return r < '0' || r > '9' })})
		}
	}
	return out
}

// hexNeedle returns what to search for to find the bytes of v in hex.
func hexNeedle(v string) credNeedle {
	digits := hex.EncodeToString([]byte(v))
	table := make([]int, len(digits))
	for i, k := 1, 0; i < len(digits); i++ {
		for k > 0 && digits[i] != digits[k] {
			k = table[k-1]
		}
		if digits[i] == digits[k] {
			k++
		}
		table[i] = k
	}
	return credNeedle{text: digits, table: table}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool {
	return isDigit(c) || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// span is a part of a text, from start up to end.
type span struct{ start, end int }

// redactNeedles returns text with every part that holds one of the needles
// replaced by RedactedPlaceholder.
func redactNeedles(text string, needles []credNeedle) string {
	var plain []credNeedle
	var found []span
	for _, n := range needles {
		if n.table != nil {
			found = appendHexSpans(found, text, n)
		} else {
			plain = append(plain, n)
		}
	}
	if len(plain) > 0 {
		// The spans found in the decoded forms are carried back form by
		// form to where they stand in the text. There, none cuts an escape
		// in two: what is left of it would make JSON invalid.
		forms := []string{text}
		for len(forms) <= maxDecodings {
			last := forms[len(forms)-1]
			decoded := decodeEscapes(last)
			if decoded == last {
				break
			}
			forms = append(forms, decoded)
		}
		var spans []span
		for i, form := range slices.Backward(forms) {
			if i < len(forms)-1 {
				spans = encodedSpans(form, spans, true)
			}
			spans = mergeSpans(appendSpans(spans, form, plain))
		}
		found = append(found, encodedSpans(text, spans, false)...)
	}
	if len(found) == 0 {
		return text
	}
	return replaceSpans(text, mergeSpans(found))
}

// mergeSpans sorts spans and joins those that overlap or touch.
func mergeSpans(spans []span) []span {
	slices.SortFunc(spans, func(a, b span) int { return a.start - b.start })
	out := spans[:0]
	for _, s := range spans {
		if n := len(out); n > 0 && s.start <= out[n-1].end {
			out[n-1].end = max(out[n-1].end, s.end)
			continue
		}
		out = append(out, s)
	}
	return out
}

// appendSpans adds where the needles stand in text.
func appendSpans(spans []span, text string, needles []credNeedle) []span {
	for _, n := range needles {
		for from := 0; ; {
			at := strings.Index(text[from:], n.text)
			if at < 0 {
				break
			}
			hit := span{from + at, from + at + len(n.text)}
			from = hit.end
			if n.digits {
				whole := hit
				for whole.start > 0 && isDigit(text[whole.start-1]) {
					whole.start--
				}
				for whole.end < len(text) && isDigit(text[whole.end]) {
					whole.end++
				}
				from = whole.end
				if whole != hit {
					continue
				}
			}
			spans = append(spans, hit)
		}
	}
	return spans
}

// appendHexSpans adds where the hex digits of n stand in text.
func appendHexSpans(spans []span, text string, n credNeedle) []span {
	matched := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == ' ' && matched > 0 && matched%2 == 0 && text[i-1] != ' ' {
			continue
		}
		if c >= 'A' && c <= 'F' {
			c += 'a' - 'A'
		}
		for matched > 0 && c != n.text[matched] {
			matched = n.table[matched-1]
		}
		if c == n.text[matched] {
			matched++
		}
		if matched < len(n.text) {
			continue
		}
		start := i + 1
		for digits := 0; digits < len(n.text); {
			start--
			if text[start] != ' ' {
				digits++
			}
		}
		spans = append(spans, span{start, i + 1})
		matched = 0
	}
	return spans
}

// replaceSpans replaces the spans of text. In a JSON text, one that is not
// part of a string, such as a number, becomes a string.
func replaceSpans(text string, spans []span) string {
	isJSON := strings.HasPrefix(strings.TrimLeft(text, " \t\r\n"), "{") || strings.HasPrefix(strings.TrimLeft(text, " \t\r\n"), "[")
	isJSON = isJSON && json.Valid([]byte(text))
	var b strings.Builder
	b.Grow(len(text))
	done, inString, scanned := 0, false, 0
	scan := func(to int) {
		for ; scanned < to; scanned++ {
			switch {
			case text[scanned] == '"':
				inString = !inString
			case text[scanned] == '\\' && inString:
				scanned++
			}
		}
	}
	for _, s := range spans {
		if s.start < done {
			continue // within a number that was replaced as a whole
		}
		replacement := RedactedPlaceholder
		if isJSON {
			scan(s.start)
			bare := !inString
			scan(s.end)
			if bare && !inString {
				replacement = strconv.Quote(RedactedPlaceholder)
				for s.start > done && isNumberByte(text[s.start-1]) {
					s.start--
				}
				for s.end < len(text) && isNumberByte(text[s.end]) {
					s.end++
				}
			}
		}
		b.WriteString(text[done:s.start])
		b.WriteString(replacement)
		done = s.end
	}
	b.WriteString(text[done:])
	return b.String()
}

// isNumberByte reports whether c can be part of a JSON number.
func isNumberByte(c byte) bool {
	return isDigit(c) || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E'
}

// escapeStarts are the bytes an escape begins with.
const escapeStarts = `\%&`

// decodeEscapes returns text with every escape of JSON, HTML and URLs in it
// decoded once.
func decodeEscapes(text string) string {
	var out []byte
	done := 0
	for i := 0; i < len(text); {
		next := strings.IndexAny(text[i:], escapeStarts)
		if next < 0 {
			break
		}
		i += next
		if out == nil {
			out = make([]byte, 0, len(text))
		}
		out = append(out, text[done:i]...)
		var n int
		out, n = appendUnescaped(out, text[i:])
		i += n
		done = i
	}
	if out == nil {
		return text
	}
	return string(append(out, text[done:]...))
}

// encodedSpans widens spans so that none begins or ends within an escape of
// text. With decoded set, the spans are given in decodeEscapes(text), and
// the result says where they stand in text. The spans are sorted and do not
// overlap.
func encodedSpans(text string, spans []span, decoded bool) []span {
	out := make([]span, 0, len(spans))
	start := -1
	var buf [16]byte
	// A step is a part of text and where the spans count it: a run without
	// an escape, or one escape.
	for at, counted := 0, 0; at < len(text) && len(spans) > 0; {
		length, escape := strings.IndexAny(text[at:], escapeStarts), false
		if length < 0 {
			length = len(text) - at
		}
		counts := length
		if length == 0 {
			var plain []byte
			plain, length = appendUnescaped(buf[:0], text[at:])
			escape = length > 1
			if counts = length; decoded {
				counts = len(plain)
			}
		}
		for len(spans) > 0 {
			if start < 0 {
				if spans[0].start >= counted+counts {
					break
				}
				start = at
				if !escape {
					start += spans[0].start - counted
				}
			}
			if spans[0].end > counted+counts {
				break
			}
			end := at + length
			if !escape {
				end = at + spans[0].end - counted
			}
			out = append(out, span{start, end})
			spans, start = spans[1:], -1
		}
		at, counted = at+length, counted+counts
	}
	return out
}

// maxEntity bounds the length of an HTML character reference.
const maxEntity = 16

// appendUnescaped appends what the escape at the beginning of text stands
// for, and returns how many bytes of text it takes. A byte that begins none
// stands for itself.
func appendUnescaped(dst []byte, text string) (out []byte, n int) {
	switch text[0] {
	case '%':
		if c, ok := hexValue(text, 1, 2); ok {
			return append(dst, byte(c)), 3 //nolint:gosec // G115: two hex digits
		}
	case '&':
		end := 1
		for end < min(len(text), maxEntity)-1 && (isAlnum(text[end]) || text[end] == '#') {
			end++
		}
		if end < len(text) && text[end] == ';' {
			if plain := html.UnescapeString(text[:end+1]); plain != text[:end+1] {
				return append(dst, plain...), end + 1
			}
		}
	case '\\':
		if len(text) < 2 {
			break
		}
		switch c := text[1]; c {
		case 'n':
			return append(dst, '\n'), 2
		case 't':
			return append(dst, '\t'), 2
		case 'r':
			return append(dst, '\r'), 2
		case 'b':
			return append(dst, '\b'), 2
		case 'f':
			return append(dst, '\f'), 2
		case 'x':
			if v, ok := hexValue(text, 2, 2); ok {
				return append(dst, byte(v)), 4 //nolint:gosec // G115: two hex digits
			}
		case 'u':
			high, ok := hexValue(text, 2, 4)
			if !ok {
				break
			}
			if !utf16.IsSurrogate(high) {
				return utf8.AppendRune(dst, high), 6
			}
			// One half alone stays: the other may be escaped once more.
			if low, ok := hexValue(text, 8, 4); ok && text[6:8] == `\u` {
				if r := utf16.DecodeRune(high, low); r != utf8.RuneError {
					return utf8.AppendRune(dst, r), 12
				}
			}
		case '"', '\'', '\\', '/':
			return append(dst, c), 2
		}
	}
	return append(dst, text[0]), 1
}

// hexValue reads digits hex digits of text at from.
func hexValue(text string, from, digits int) (v rune, ok bool) {
	if len(text) < from+digits {
		return 0, false
	}
	for _, c := range []byte(text[from : from+digits]) {
		switch {
		case isDigit(c):
			v = v<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}
