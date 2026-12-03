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

package composite

import "github.com/dop251/goja"

// RunString runs code in rt like rt.RunString and returns what goja raises
// with a panic while it does as an error. goja catches what a script
// throws, but not all it calls for a script is inside that guard: the
// functions a promise is settled with can be the script's own (a
// constructor it names through Symbol.species), and goja calls them while
// it works off the jobs of the run. What they throw comes back as an error
// with its text (see ThrownError), and an interrupt raised there as the
// *goja.InterruptedError itself, as rt.RunString returns it (see
// Interrupted). Any other panic is not the script's and goes on (see
// raisedByGoja).
func RunString(rt *goja.Runtime, code string) (val goja.Value, err error) {
	defer func() {
		switch stop := recover().(type) {
		case nil:
		case *goja.InterruptedError:
			val, err = nil, stop
		default:
			if !raisedByGoja(stop) {
				panic(stop)
			}
			val, err = nil, ThrownError(stop)
		}
	}()
	return rt.RunString(code)
}
