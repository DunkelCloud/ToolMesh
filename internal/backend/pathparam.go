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

package backend

import (
	"fmt"
	"strings"
	"unicode"
)

// escapePathSegment percent-encodes a path parameter value for one segment
// of a URL path, with upper-case hex digits. It sends as they are the
// characters RFC 3986 allows in a segment (pchar): the unreserved
// characters A-Z a-z 0-9 - . _ ~, the sub-delims ! $ & ' ( ) * + , = and
// ":" and "@". Everything else is encoded: "/", "?", "#", "%", "[", "]",
// white space, control characters, every byte outside ASCII, and ";".
//
// url.PathEscape encodes ! ' ( ) * , as well. An API that matches the path
// before it decodes it then cannot find such an ID: the RouterOS REST API
// answers /interface/ethernet/%2A3D with 400, while *3D is the ID it handed
// out. ";" is the one sub-delim that stays encoded: servlet containers read
// it as the start of a path parameter that they cut off before they route,
// so it must never reach a server as it is. checkPathParamValue refuses it
// in a value anyway.
func escapePathSegment(s string) string {
	n := 0
	for i := 0; i < len(s); i++ {
		if !pathSegmentKeeps(s[i]) {
			n++
		}
	}
	if n == 0 {
		return s
	}
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 2*n)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if pathSegmentKeeps(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}

// pathSegmentKeeps reports whether escapePathSegment sends the byte c as it
// is.
func pathSegmentKeeps(c byte) bool {
	if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' {
		return true
	}
	switch c {
	case '-', '.', '_', '~', // unreserved
		'!', '$', '&', '\'', '(', ')', '*', '+', ',', '=', // sub-delims except ";"
		':', '@':
		return true
	}
	return false
}

// maxPathParamDecodes is how many rounds of percent-decoding
// checkPathParamValue looks through. Each layer between ToolMesh and the API
// that decodes the path once more, such as a proxy that forwards the
// decoded path to a server that decodes it again, is one round. A value
// that still holds escapes after that many rounds is refused: no ID is
// encoded that deeply.
const maxPathParamDecodes = 4

// checkPathParamValue refuses a path parameter value that a server, or a
// proxy in front of it, could read as more than the one opaque segment the
// tool path gives it. It checks the value and every form that further
// rounds of percent-decoding turn it into: escapePathSegment sends a "%" of
// the value as "%25", but a chain that decodes twice reads the value
// "%2e%2e" as "..". It refuses
//
//   - "." and "..", also with white space around them or with "+", which a
//     server that form-decodes its path reads as a space, as the whole
//     value or as a part between two "/" of it. URL resolution or the
//     server would walk up the path; a "/" is sent as "%2F", but a proxy
//     that decodes it turns "../admin" into two segments.
//   - ";": servlet containers (Tomcat, Jetty and what is built on them) cut
//     a ";..." suffix off every segment before they route, so "..;x" would
//     act as "..", and "42;x" would name another object than the one a
//     gate policy saw.
//   - "\", which some servers read as "/".
//   - control characters: no ID holds one, and a layer that cuts a value
//     at a NUL or drops such characters would see another value.
func checkPathParamValue(name, value string) error {
	form := value
	for round := 0; ; round++ {
		if err := checkPathParamForm(name, form); err != nil {
			if round > 0 {
				return fmt.Errorf("%w after percent-decoding (value %q)", err, value)
			}
			return err
		}
		decoded := percentDecode(form)
		if decoded == form {
			return nil
		}
		if round == maxPathParamDecodes {
			return fmt.Errorf("path parameter %q still holds percent-escapes after %d rounds of decoding", name, maxPathParamDecodes)
		}
		form = decoded
	}
}

// checkPathParamForm applies the rules of checkPathParamValue to one form
// of a value.
func checkPathParamForm(name, form string) error {
	if strings.IndexFunc(form, unicode.IsControl) >= 0 {
		return fmt.Errorf("path parameter %q cannot contain control characters", name)
	}
	if i := strings.IndexAny(form, `;\`); i >= 0 {
		return fmt.Errorf("path parameter %q cannot contain %q", name, form[i:i+1])
	}
	if !strings.Contains(form, "/") {
		if isDotSegment(form) {
			return fmt.Errorf("path parameter %q cannot be %q", name, form)
		}
		return nil
	}
	for _, segment := range strings.Split(form, "/") {
		if isDotSegment(segment) {
			return fmt.Errorf("path parameter %q cannot have a %q segment", name, segment)
		}
	}
	return nil
}

// isDotSegment reports whether s is "." or "..", also with white space
// around it or with "+" there, which a server that form-decodes its path
// reads as a space.
func isDotSegment(s string) bool {
	t := strings.TrimSpace(strings.ReplaceAll(s, "+", " "))
	return t == "." || t == ".."
}

// percentDecode replaces every "%" that two hex digits follow with the byte
// they name and leaves any other "%" as it is, as a lenient decoder does.
func percentDecode(s string) string {
	i := strings.IndexByte(s, '%')
	if i < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:i])
	for ; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, okHi := unhex(s[i+1])
			lo, okLo := unhex(s[i+2])
			if okHi && okLo {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// unhex returns the value of the hex digit c and whether c is one.
func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
