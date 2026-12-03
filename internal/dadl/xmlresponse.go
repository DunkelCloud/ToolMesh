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
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
)

// FeatureXMLResponse is the requires.features identifier a file must list
// when a response block declares format: xml. A runtime without the feature
// then refuses the file instead of ignoring the key and returning XML text
// where the tool's result_path, transform and redact expect JSON. A ToolMesh
// extension that DADL spec v0.2 does not define.
const FeatureXMLResponse = "xml_response"

// Values of response.format. ResponseFormatJSON, the default, passes the
// body on as the API sent it; ResponseFormatXML converts it to JSON first.
const (
	ResponseFormatJSON = "json"
	ResponseFormatXML  = "xml"
)

// Keys of the JSON form of an XML element that do not come from a child
// element: attributes are named with XMLAttributePrefix before their local
// name, and the text of an element that also has attributes or child
// elements is kept under XMLTextKey. Neither can collide with the name of a
// child element, as an XML name starts with neither character.
const (
	XMLAttributePrefix = "@"
	XMLTextKey         = "#text"
)

// Limits of the XML conversion. The size of the document is bounded by the
// backend's max_response_size before it gets here; these bound what a
// document of that size can make the converter build.
const (
	// MaxXMLDepth is the deepest nesting of elements the converter accepts,
	// the root element counting as 1. API answers nest a handful of levels.
	MaxXMLDepth = 64
	// MaxXMLNodes is the largest number of elements and attributes, taken
	// together, the converter accepts. A page of 1,000 S3 objects or IAM
	// users has well under 20,000.
	MaxXMLNodes = 200_000
)

// utf8BOM is the byte order mark some servers put before a UTF-8 document.
var utf8BOM = []byte("\xef\xbb\xbf")

// XMLOptions are the settings of the conversion of an XML answer to JSON.
type XMLOptions struct {
	// Arrays are the local names of the elements that always become JSON
	// arrays, also when the element occurs only once (response.xml_arrays).
	Arrays []string
}

// EffectiveXMLOptions returns the XML settings for the answers of a tool
// whose own response block is tool and whose backend's defaults.response is
// defaults, and whether its answers are XML at all. Unlike the other keys of
// a response block, which a tool-level block replaces as a whole, format and
// xml_arrays describe the API's wire format and are taken from the defaults
// too: the tool's format wins over the default one, and the xml_arrays of
// both add up, as redact does.
func EffectiveXMLOptions(tool, defaults *ResponseConfig) (XMLOptions, bool) {
	format := ""
	if defaults != nil {
		format = defaults.Format
	}
	if tool != nil && tool.Format != "" {
		format = tool.Format
	}
	if format != ResponseFormatXML {
		return XMLOptions{}, false
	}
	var opts XMLOptions
	for _, rc := range []*ResponseConfig{defaults, tool} {
		if rc == nil {
			continue
		}
		for _, name := range rc.XMLArrays {
			if !slices.Contains(opts.Arrays, name) {
				opts.Arrays = append(opts.Arrays, name)
			}
		}
	}
	return opts, true
}

// ErrorXMLOptions returns the XML settings for the error answers of a tool
// with the error config cfg and the response blocks tool and defaults, and
// whether its error answers are read as XML at all. errors.format decides:
// xml reads them as XML (DADL spec v0.2 reserves the value and leaves its
// parsing to the implementation), json and text do not, and without a
// format the error answers follow the tool's answers (response.format).
// The xml_arrays of the tool's answers apply to its error answers too.
func ErrorXMLOptions(cfg *ErrorConfig, tool, defaults *ResponseConfig) (XMLOptions, bool) {
	if cfg == nil {
		return XMLOptions{}, false
	}
	opts, isXML := EffectiveXMLOptions(tool, defaults)
	switch cfg.Format {
	case ResponseFormatXML:
		return opts, true
	case "":
		return opts, isXML
	default:
		return XMLOptions{}, false
	}
}

// XMLToJSON converts an XML document to JSON, so that result_path,
// transform, redact and the errors paths can read it:
//
//   - The document becomes an object with one member, named after the root
//     element.
//   - An element without attributes and child elements becomes a string: its
//     text, entities decoded, white space kept (an empty element is "").
//   - Any other element becomes an object. Its attributes are members named
//     "@" and the local name, its child elements members named by their
//     local name, and its text, if it is more than white space, the member
//     "#text": the text pieces between the child elements joined as they
//     stand.
//   - Namespaces are dropped: names are local names, and xmlns declarations
//     are not attributes. Of two attributes with the same local name the
//     first is kept.
//   - Child elements with the same local name become an array, in document
//     order. An element named in opts.Arrays is always an array, also when
//     it occurs once; one that does not occur is absent.
//   - Values are strings: the converter does not guess numbers or booleans.
//
// Comments and processing instructions are skipped. A document type
// declaration (<!DOCTYPE ...>) is refused, so no entity it declares is ever
// expanded; encoding/xml expands only the five predefined entities and
// character references, and never loads an external document. The document
// must be UTF-8, have one root element and nothing but white space outside
// it, nest no deeper than MaxXMLDepth and have at most MaxXMLNodes elements
// and attributes. An error names the rule the answer breaks, and for a
// syntax error the line, but never quotes the answer.
func XMLToJSON(body []byte, opts XMLOptions) ([]byte, error) {
	doc, err := decodeXMLDocument(body, opts)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// The values are the API's text: keep <, > and & readable.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode the converted XML answer: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// newXMLDecoder returns the decoder XMLToJSON reads with: strict, no
// entities beyond the predefined ones, no charset other than UTF-8.
func newXMLDecoder(body []byte) *xml.Decoder {
	dec := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(body, utf8BOM)))
	dec.Strict = true
	dec.Entity = nil
	dec.AutoClose = nil
	dec.CharsetReader = nil
	return dec
}

// xmlElement is an element whose end tag has not been read yet.
type xmlElement struct {
	name    string
	members map[string]any // attributes and child elements; nil while there are none
	text    strings.Builder
}

// add stores the value of a child element under its local name: as the
// value itself the first time, as an array from the second time on, and
// as an array from the start when arrays names it. A child's value is a
// string or an object, never an array, so an array under name always is
// one that add made.
func (e *xmlElement) add(name string, value any, arrays map[string]bool) {
	if e.members == nil {
		e.members = make(map[string]any)
	}
	prev, exists := e.members[name]
	switch {
	case !exists && arrays[name]:
		e.members[name] = []any{value}
	case !exists:
		e.members[name] = value
	default:
		if list, ok := prev.([]any); ok {
			e.members[name] = append(list, value)
		} else {
			e.members[name] = []any{prev, value}
		}
	}
}

// value returns the JSON form of the element once its end tag is read.
func (e *xmlElement) value() any {
	text := e.text.String()
	if e.members == nil {
		return text
	}
	if strings.TrimSpace(text) != "" {
		e.members[XMLTextKey] = text
	}
	return e.members
}

// decodeXMLDocument reads body token by token. It keeps the open elements on
// a stack instead of recursing, so the depth of the document cannot exhaust
// the goroutine stack, and checks the limits as it goes.
func decodeXMLDocument(body []byte, opts XMLOptions) (map[string]any, error) {
	arrays := make(map[string]bool, len(opts.Arrays))
	for _, name := range opts.Arrays {
		arrays[name] = true
	}
	dec := newXMLDecoder(body)
	document := &xmlElement{}
	var open []*xmlElement
	nodes := 0
	rootDone := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, notWellFormed(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(open) == 0 && rootDone {
				return nil, errors.New("the XML answer has more than one root element")
			}
			if len(open) >= MaxXMLDepth {
				return nil, fmt.Errorf("the XML answer nests elements more than %d deep", MaxXMLDepth)
			}
			nodes += 1 + len(t.Attr)
			if nodes > MaxXMLNodes {
				return nil, fmt.Errorf("the XML answer has more than %d elements and attributes", MaxXMLNodes)
			}
			el := &xmlElement{name: t.Name.Local}
			for _, attr := range t.Attr {
				if attr.Name.Space == "xmlns" || (attr.Name.Space == "" && attr.Name.Local == "xmlns") {
					continue // a namespace declaration, not data
				}
				if el.members == nil {
					el.members = make(map[string]any)
				}
				key := XMLAttributePrefix + attr.Name.Local
				if _, dup := el.members[key]; !dup {
					el.members[key] = attr.Value
				}
			}
			open = append(open, el)
		case xml.EndElement:
			// The strict decoder has checked that the end tag matches.
			el := open[len(open)-1]
			open = open[:len(open)-1]
			parent := document
			if len(open) > 0 {
				parent = open[len(open)-1]
			} else {
				rootDone = true
			}
			parent.add(el.name, el.value(), arrays)
		case xml.CharData:
			if len(open) == 0 {
				if len(bytes.TrimSpace(t)) == 0 {
					continue
				}
				if rootDone {
					return nil, fmt.Errorf("the XML answer has text after its root element")
				}
				return nil, fmt.Errorf("the answer is not XML: it starts with text, not with an element")
			}
			open[len(open)-1].text.Write(t)
		case xml.Directive:
			return nil, fmt.Errorf("the XML answer has a document type declaration or another <!...> directive, which is not accepted")
		case xml.Comment, xml.ProcInst:
			// Not data. The decoder itself checks the encoding a <?xml?>
			// declaration names and refuses any but UTF-8.
		}
	}
	if !rootDone {
		return nil, fmt.Errorf("the answer has no XML root element")
	}
	return document.members, nil
}

// notWellFormed returns the error of an answer the decoder refused, without
// the decoder's message: that quotes the answer (the name of an element or
// entity, the encoding the declaration names), and the error reaches the
// caller when a tool with response.redact fails on the answer, and the log
// otherwise. Only the line of a syntax error is kept.
func notWellFormed(err error) error {
	var syntaxErr *xml.SyntaxError
	if errors.As(err, &syntaxErr) {
		return fmt.Errorf("the answer is not well-formed XML (line %d)", syntaxErr.Line)
	}
	return errors.New("the answer is not well-formed XML, or its XML declaration names a version other than 1.0 or an encoding other than UTF-8")
}

// ExtractXMLResult applies result_path to the converted answer of a tool
// whose answers are XML (response.format: xml). It works as ExtractResult,
// except that the path reaches the same elements whether an element occurs
// once or several times, by the rules of RedactXMLResult, so that a redact
// path after it does too:
//
//   - a name selector that meets an array applies to each of its items,
//     and "#text" selects an element that is a plain string;
//   - [0] and [-1] select a value that is not an array as a list of one;
//   - [*] and .* select the occurrences of an element: the items of an
//     array, or the value itself when it is not an array. Unlike in a
//     redact path, they do not select the members of an object. Those
//     would come out without their names: the members of an element that
//     occurs once would be a list of bare values, where several elements
//     are a list of objects, and no redact path after result_path could
//     name the secret among them.
//
// The result is the value the path reaches when the path has no wildcard
// and meets no array on the way; otherwise it is the list of the values it
// reaches. A path without a wildcard that reaches nothing is an error, as
// in ExtractResult; one with a wildcard gives an empty list.
func ExtractXMLResult(body []byte, resultPath string) ([]byte, error) {
	if resultPath == "" {
		return body, nil
	}
	jp, err := NewJSONPath(resultPath)
	if err != nil {
		return nil, &ExpressionError{Field: FieldResultPath, Err: fmt.Errorf("parse %q: %w", resultPath, err)}
	}
	var data any
	if err := jsonUnmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}
	values, many := selectXMLValues(data, jp.segments)
	switch {
	case jp.hasWildcard():
		if values == nil {
			values = []any{}
		}
		return jsonMarshal(values)
	case len(values) == 0:
		return nil, fmt.Errorf("extract result_path %q: the answer has no value at this path", resultPath)
	case many:
		return jsonMarshal(values)
	default:
		return jsonMarshal(values[0])
	}
}

// selectXMLValues returns the values segs reach from data by the rules of
// ExtractXMLResult, and whether a name selector met an array on the way.
func selectXMLValues(data any, segs []pathSegment) (values []any, many bool) {
	values = []any{data}
	for _, seg := range segs {
		named := values
		if seg.field != "" {
			named = nil
			for _, v := range values {
				items, isArray := v.([]any)
				if !isArray {
					named = appendXMLMember(named, v, seg.field)
					continue
				}
				many = true
				for _, item := range items {
					named = appendXMLMember(named, item, seg.field)
				}
			}
		}
		var selected []any
		for _, v := range named {
			selected = appendXMLSelected(selected, v, seg)
		}
		values = selected
	}
	return values, many
}

// appendXMLMember appends to out the member name of v: of an object its
// member, of a string, which is an element with nothing but text, the
// string itself for "#text".
func appendXMLMember(out []any, v any, name string) []any {
	switch t := v.(type) {
	case map[string]any:
		if member, ok := t[name]; ok {
			out = append(out, member)
		}
	case string:
		if name == XMLTextKey {
			out = append(out, t)
		}
	}
	return out
}

// appendXMLSelected appends to out what the index or wildcard of seg
// selects in v, or v itself when seg has neither; v stands for the
// occurrences of an element (see ExtractXMLResult).
func appendXMLSelected(out []any, v any, seg pathSegment) []any {
	items, isArray := v.([]any)
	switch {
	case seg.wildcard && isArray:
		return append(out, items...)
	case seg.index != nil && isArray:
		idx := *seg.index
		if idx < 0 {
			idx += len(items)
		}
		if idx < 0 || idx >= len(items) {
			return out
		}
		return append(out, items[idx])
	case seg.index != nil && *seg.index != 0 && *seg.index != -1:
		return out
	default:
		return append(out, v)
	}
}

// validXMLArrayName reports whether name can stand in response.xml_arrays:
// the local name of an element, without a namespace prefix, white space or
// a character that cannot occur in an XML name.
func validXMLArrayName(name string) bool {
	if name == "" || strings.ContainsAny(name, `:@#<>&"'=/`) {
		return false
	}
	return !strings.ContainsFunc(name, unicode.IsSpace)
}

// validateResponseFormat checks format and xml_arrays of one response block.
func validateResponseFormat(rc *ResponseConfig, prefix string) error {
	switch rc.Format {
	case "", ResponseFormatJSON, ResponseFormatXML:
	default:
		return fmt.Errorf("%s.format must be %s or %s; got %q", prefix, ResponseFormatJSON, ResponseFormatXML, rc.Format)
	}
	if len(rc.XMLArrays) > 0 && rc.Format == ResponseFormatJSON {
		return fmt.Errorf("%s.xml_arrays cannot be combined with format: %s", prefix, ResponseFormatJSON)
	}
	for _, name := range rc.XMLArrays {
		if !validXMLArrayName(name) {
			return fmt.Errorf("%s.xml_arrays entry %q is not the local name of an element (no namespace prefix, no @ or #)", prefix, name)
		}
	}
	return nil
}

// validateXMLResponse checks the XML settings across the file: a tool's
// xml_arrays need format: xml in its own block or under defaults.response,
// and a file in which any response block declares format: xml lists
// FeatureXMLResponse in requires.features.
func validateXMLResponse(spec *Spec) error {
	names := make([]string, 0, len(spec.Backend.Tools))
	for name := range spec.Backend.Tools {
		names = append(names, name)
	}
	slices.Sort(names)
	defaults := spec.Backend.Defaults.Response
	uses := defaults != nil && defaults.Format == ResponseFormatXML
	where := "defaults.response"
	for _, name := range names {
		rc := spec.Backend.Tools[name].Response
		if rc == nil {
			continue
		}
		_, isXML := EffectiveXMLOptions(rc, defaults)
		if len(rc.XMLArrays) > 0 && !isXML {
			return fmt.Errorf("tool %q: response.xml_arrays needs format: %s in the tool's response block or under defaults.response", name, ResponseFormatXML)
		}
		if rc.Format == ResponseFormatXML && !uses {
			uses = true
			where = fmt.Sprintf("tool %q", name)
		}
	}
	if !uses || (spec.Requires != nil && slices.Contains(spec.Requires.Features, FeatureXMLResponse)) {
		return nil
	}
	return fmt.Errorf("%s declares response format: %s, so requires.features must list %q", where, ResponseFormatXML, FeatureXMLResponse)
}
