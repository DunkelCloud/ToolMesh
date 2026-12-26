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

package mcp

import (
	"math"
	"slices"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
)

const (
	// maxToolDescription is how long the description of a tool may get, in
	// the characters of JavaScript (UTF-16 code units). Claude Code cuts off
	// what is beyond that for a tool it loads through tool search, and
	// neither the model nor the server learns what was lost.
	maxToolDescription = 16384
	// minCatalogText is the length below which a text about a backend says
	// too little to be worth its place.
	minCatalogText = 32
	// catalogSeparator stands between two entries of the catalog.
	catalogSeparator = "; "
	// catalogColon stands between the names of an entry and its text.
	catalogColon = ": "
)

// catalogEntry is one line of the catalog in the description of
// execute_code: a text about one backend, or about several of one kind.
type catalogEntry struct {
	names []string
	text  string
}

// label returns what stands before the text of the entry.
func (e *catalogEntry) label() string {
	return strings.Join(e.names, ", ") + catalogColon
}

// buildBackendDescription generates a summary of available backends and their
// hints for inclusion in the execute_code tool description, in at most room
// characters. The list of names is never shortened: it is what lets a model
// address each instance.
func (h *Handler) buildBackendDescription(room int) string {
	summarizer, ok := h.backend.(backend.BackendSummarizer)
	if !ok {
		return ""
	}

	infos := summarizer.BackendSummaries()
	if len(infos) == 0 {
		return ""
	}

	// "Available backends" line keeps every instance name — the grouping is
	// only an optimization for the hints block.
	names := make([]string, 0, len(infos))
	for _, info := range infos {
		names = append(names, info.Name)
	}
	desc := "Available backends: " + strings.Join(names, ", ") + ", and more — call discover_tools to discover all current backends and their tool signatures"

	const heading = ". Hints: "
	if hints := buildGroupedHints(infos, room-textLen(desc)-textLen(heading)); hints != "" {
		desc += heading + hints
	}

	return desc
}

// buildGroupedHints renders a "name1: text; name2, name3: text; ..." line of
// at most room characters. Backends that share a non-empty SpecID, instances
// of one API, are collapsed into one entry with their names in alphabetical
// order; the others have an entry each. Infos with nothing to say are skipped.
//
// The text is the backend's Description — what the API is — falling back to
// the operator Hint for backends that carry no description of their own
// (upstream MCP servers). The first-use notice takes the opposite view and
// delivers only Hint: this catalog line describes the shelf, the notice passes
// on what the operator wants known before someone reaches for it.
//
// Hints of the operator come first and are shortened last: they are written
// for this deployment, while a description says what a model often knows from
// the name. Within the two kinds the order is that of the input.
func buildGroupedHints(infos []backend.BackendInfo, room int) string {
	var hints, descriptions []*catalogEntry
	bySpec := make(map[string]*catalogEntry) // only for a non-empty SpecID

	for _, info := range infos {
		text, entries := oneLine(info.Description), &descriptions
		if text == "" {
			text, entries = strings.TrimSpace(info.Hint), &hints
		}
		if text == "" {
			continue
		}
		if e, ok := bySpec[info.SpecID]; ok && info.SpecID != "" {
			e.names = append(e.names, info.Name)
			continue
		}
		e := &catalogEntry{names: []string{info.Name}, text: text}
		*entries = append(*entries, e)
		if info.SpecID != "" {
			bySpec[info.SpecID] = e
		}
	}
	for _, e := range slices.Concat(hints, descriptions) {
		sort.Strings(e.names)
	}

	parts, room := fitCatalog(hints, room)
	more, _ := fitCatalog(descriptions, room)
	return strings.Join(append(parts, more...), catalogSeparator)
}

// fitCatalog renders the entries so that they take at most room characters,
// each with a separator, and returns what is left of the room. Where they are
// too long together, the longest texts are shortened to one length and the
// others stay whole. Entries at the end are left out when the rest would keep
// less than minCatalogText of their texts.
func fitCatalog(entries []*catalogEntry, room int) (parts []string, left int) {
	for ; len(entries) > 0; entries = entries[:len(entries)-1] {
		limit := catalogTextLimit(entries, room)
		if limit < minCatalogText {
			continue
		}
		parts = make([]string, 0, len(entries))
		for _, e := range entries {
			part := e.label() + shortenText(e.text, limit)
			parts = append(parts, part)
			room -= textLen(part) + textLen(catalogSeparator)
		}
		return parts, room
	}
	return nil, room
}

// catalogTextLimit returns the largest length that the texts of the entries
// can have for all of them to fit into room, math.MaxInt when they fit whole.
func catalogTextLimit(entries []*catalogEntry, room int) int {
	lengths := make([]int, 0, len(entries))
	for _, e := range entries {
		room -= textLen(e.label()) + textLen(catalogSeparator)
		lengths = append(lengths, textLen(e.text))
	}
	slices.Sort(lengths)
	for i, n := range lengths {
		// What the shorter texts leave is shared by the longer ones.
		if share := room / (len(lengths) - i); n > share {
			return share
		}
		room -= n
	}
	return math.MaxInt
}

// shortenText returns text with at most limit characters. A text that is
// longer ends after a word, with an ellipsis in place of the rest.
func shortenText(text string, limit int) string {
	if textLen(text) <= limit {
		return text
	}
	const ellipsis = "…"
	end, used := 0, textLen(ellipsis)
	for i, r := range text {
		if used += utf16.RuneLen(r); used > limit {
			end = i
			break
		}
	}
	cut := text[:end]
	if next := text[end]; next != ' ' && next != '\n' {
		// A text without a space near its end, a long URL say, is cut where it is.
		if space := strings.LastIndexAny(cut, " \n"); space > len(cut)/2 {
			cut = cut[:space]
		}
	}
	return strings.TrimRight(cut, " \n,;:.([{-–—") + ellipsis
}

// oneLine returns text with every run of white space as one space.
func oneLine(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// textLen returns the length of text in the characters of JavaScript.
func textLen(text string) int {
	n := 0
	for _, r := range text {
		n += utf16.RuneLen(r)
	}
	return n
}
