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

package version

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		in     string
		want   Number
		wantOK bool
	}{
		{"0.9.0", Number{0, 9, 0}, true},
		{"1.2", Number{1, 2, 0}, true},
		{"v1.2.3", Number{1, 2, 3}, true},
		{" 1.0.0 ", Number{1, 0, 0}, true},
		{"dev", Number{}, false},
		{"main", Number{}, false},
		{"v0.7.0-12-gcddefea", Number{}, false},
		{"v0.7.0-dirty", Number{}, false},
		{"1.0.0-rc1", Number{}, false},
		{"1.99999999999999999999.0", Number{}, false},
		{"1", Number{}, false},
		{"", Number{}, false},
	}
	for _, tt := range tests {
		got, ok := Parse(tt.in)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("Parse(%q) = %v, %v, want %v, %v", tt.in, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestNumber_Compare(t *testing.T) {
	tests := []struct {
		a, b Number
		want int
	}{
		{Number{0, 8, 0}, Number{0, 8, 0}, 0},
		{Number{0, 8, 0}, Number{0, 7, 9}, 1},
		{Number{0, 9, 1}, Number{0, 10, 0}, -1},
		{Number{1, 0, 0}, Number{0, 99, 99}, 1},
		{Number{0, 8, 1}, Number{0, 8, 2}, -1},
	}
	for _, tt := range tests {
		if got := tt.a.Compare(tt.b); got != tt.want {
			t.Errorf("%v.Compare(%v) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}
