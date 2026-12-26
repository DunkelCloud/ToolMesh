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

// Package jsonsize tells how much a JSON document holds before it is decoded.
// The size of the text does not: an empty list has two bytes and takes many
// times that in memory.
package jsonsize

// Count returns how many lists and objects a JSON document has, and how many
// commas and colons separate what is in them, without decoding it. The sum is
// the number of its values and names, up to a few, and more than that for
// lists of lists. A text that is no JSON gives some number.
func Count(doc []byte) (containers, separators int) {
	for i := 0; i < len(doc); i++ {
		switch doc[i] {
		case '[', '{':
			containers++
		case ',', ':':
			separators++
		case '"':
			for i++; i < len(doc) && doc[i] != '"'; i++ {
				if doc[i] == '\\' {
					i++
				}
			}
		}
	}
	return containers, separators
}
