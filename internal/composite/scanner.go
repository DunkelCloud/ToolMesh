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

import (
	"fmt"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/file"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/unistring"
)

// Violation represents a single static analysis finding.
type Violation struct {
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
}

// scanBlocklist is the set of names that composite code may not use as a
// variable. Most of them are host globals of Node.js and browsers (require,
// fetch, process, the timers, ...): the sandbox binds none of them, and
// LockdownRuntime deletes them should a runtime ever bring one along. As the
// property of a data object they are ordinary keys (a composer.json has a
// "require" section, a device an "os" field, a JSON:API link a "self"), so
// member access to them is refused only on a base that names the global
// object; see checkMember. The names that are dangerous on every object are
// in scanPropertyBlocklist.
var scanBlocklist = map[unistring.String]bool{
	jsIdentFetch:                true,
	"XMLHttpRequest":            true,
	jsIdentRequire:              true,
	"import":                    true,
	jsIdentProcess:              true,
	"fs":                        true,
	"os":                        true,
	"child_process":             true,
	jsIdentGlobalThis:           true,
	jsIdentSetTimeout:           true,
	"setInterval":               true,
	"setImmediate":              true,
	"clearTimeout":              true,
	"clearInterval":             true,
	"clearImmediate":            true,
	jsIdentWindow:               true,
	jsIdentSelf:                 true,
	"global":                    true,
	"constructor":               true,
	"__proto__":                 true,
	"getOwnPropertyDescriptor":  true,
	"getOwnPropertyDescriptors": true,
	"Reflect":                   true,
}

// scanPropertyBlocklist is the set of property names that are forbidden as a
// member of any object, whatever the base. They lead into the runtime's own
// machinery wherever they are read: the constructor slot to the Function
// constructors, __proto__ and the property-descriptor functions to the
// prototype chain and the accessors on it, and Reflect is a global the
// runtime does bind. A key of
// that name in data can be read without naming it as a member, e.g. through
// Object.entries.
var scanPropertyBlocklist = map[unistring.String]bool{
	"constructor":               true,
	"__proto__":                 true,
	"getOwnPropertyDescriptor":  true,
	"getOwnPropertyDescriptors": true,
	"Reflect":                   true,
}

// ScanCode performs static analysis on composite JavaScript code.
// It parses the code and walks the AST looking for:
//   - Identifier nodes matching the blocklist
//   - CallExpression nodes calling eval/Function
//   - DotExpression nodes accessing globalThis/window/self
//   - Member access, dot (obj.constructor) or bracket with a literal key
//     (obj["constructor"], obj[`constructor`]), to a name of
//     scanPropertyBlocklist on any base, or to a name of scanBlocklist on
//     `this`, which in sloppy code is the global object
//
// The scan is defense in depth, not the sandbox boundary: a key built at run
// time (obj["con" + "structor"]) or an alias (const g = this; g.require)
// escapes it. The boundary is the runtime: it binds none of the host globals,
// so no base, the global object included, yields one, and LockdownRuntime
// clears the constructor slots that lead to the Function constructors.
//
// Returns a list of violations with line numbers.
func ScanCode(code, compositeName string) ([]Violation, error) {
	// Wrap in async IIFE to allow await at top level (mirrors runtime behavior)
	wrappedCode := "(async function() {\n" + code + "\n})()"
	fileSet := &file.FileSet{}
	program, err := parser.ParseFile(fileSet, compositeName, wrappedCode, 0)
	if err != nil {
		return nil, fmt.Errorf("parse composite %s: %w", compositeName, err)
	}

	var violations []Violation
	walkNode(program, fileSet, &violations)

	// Adjust line numbers to account for the wrapper (line 1 = async function wrapper)
	for i := range violations {
		if violations[i].Line > 0 {
			violations[i].Line--
		}
	}

	return violations, nil
}

// walkNode recursively walks an AST node and collects violations.
func walkNode(node ast.Node, fileSet *file.FileSet, violations *[]Violation) {
	if node == nil {
		return
	}

	switch n := node.(type) {
	case *ast.Program:
		for _, stmt := range n.Body {
			walkStatement(stmt, fileSet, violations)
		}

	case *ast.Identifier:
		checkIdentifier(n, fileSet, violations)

	case *ast.CallExpression:
		// Check if calling eval or Function
		if ident, ok := n.Callee.(*ast.Identifier); ok {
			if ident.Name == "eval" || ident.Name == "Function" {
				pos := resolvePosition(fileSet, ident.Idx)
				*violations = append(*violations, Violation{
					Line:    pos.Line,
					Column:  pos.Column,
					Message: fmt.Sprintf("forbidden call to %s()", string(ident.Name)),
				})
			}
		}
		walkExpression(n.Callee, fileSet, violations)
		for _, arg := range n.ArgumentList {
			walkExpression(arg, fileSet, violations)
		}

	case *ast.DotExpression:
		// Check if accessing globalThis.*, window.*, self.*. This carries the
		// more specific message, so report it and stop — don't also flag the
		// property name below for the same expression.
		if ident, ok := n.Left.(*ast.Identifier); ok {
			if ident.Name == jsIdentGlobalThis || ident.Name == jsIdentWindow || ident.Name == jsIdentSelf {
				pos := resolvePosition(fileSet, ident.Idx)
				*violations = append(*violations, Violation{
					Line:    pos.Line,
					Column:  pos.Column,
					Message: fmt.Sprintf("forbidden access to %s.%s", string(ident.Name), string(n.Identifier.Name)),
				})
				// Don't walk left side again — already reported
				break
			}
		}
		// Flag a forbidden property NAME on any other base, so that member access
		// such as obj.constructor / obj.__proto__ / obj.Reflect or this.require is
		// caught — not only the bare identifier form — while data.require stays
		// a plain read (see checkMember). The member position is always a read,
		// so this does not affect property definitions.
		checkMember(n.Left, n.Identifier.Name, n.Identifier.Idx, "."+string(n.Identifier.Name), fileSet, violations)
		walkExpression(n.Left, fileSet, violations)

	}
}

func checkIdentifier(ident *ast.Identifier, fileSet *file.FileSet, violations *[]Violation) {
	if scanBlocklist[ident.Name] {
		pos := resolvePosition(fileSet, ident.Idx)
		*violations = append(*violations, Violation{
			Line:    pos.Line,
			Column:  pos.Column,
			Message: fmt.Sprintf("forbidden identifier: %s", string(ident.Name)),
		})
	}
}

// checkMember reports member access to the property name on base, written in
// the source as shown (".require" or `["require"]`). A name of
// scanPropertyBlocklist is refused on every base. A name of scanBlocklist is
// refused only on `this`, the one keyword that can name the global object,
// where the name would mean the global. On any other base it is a key of the
// object: pkg.require?.php reads a composer.json, not the require function,
// which the sandbox does not have. The bases globalThis, window, self and
// global are refused as identifiers of their own.
func checkMember(base ast.Expression, name unistring.String, idx file.Idx, shown string, fileSet *file.FileSet, violations *[]Violation) {
	var msg string
	switch {
	case scanPropertyBlocklist[name]:
		msg = "forbidden property access: " + shown
	case scanBlocklist[name] && isThis(base):
		msg = "forbidden access to this" + shown
	default:
		return
	}
	pos := resolvePosition(fileSet, idx)
	*violations = append(*violations, Violation{
		Line:    pos.Line,
		Column:  pos.Column,
		Message: msg,
	})
}

// isThis reports whether expr is `this`, also as the base of an optional
// chain (this?.require).
func isThis(expr ast.Expression) bool {
	for {
		switch e := expr.(type) {
		case *ast.ThisExpression:
			return true
		case *ast.Optional:
			expr = e.Expression
		case *ast.OptionalChain:
			expr = e.Expression
		default:
			return false
		}
	}
}

// literalKey returns the property name of a bracket member that is written as
// a literal: a string ("require") or a template without substitutions
// (`require`). A computed key yields ok == false.
func literalKey(member ast.Expression) (name unistring.String, idx file.Idx, ok bool) {
	switch m := member.(type) {
	case *ast.StringLiteral:
		return m.Value, m.Idx, true
	case *ast.TemplateLiteral:
		if m.Tag == nil && len(m.Expressions) == 0 && len(m.Elements) == 1 {
			return m.Elements[0].Parsed, m.Elements[0].Idx, true
		}
	}
	return "", 0, false
}

func resolvePosition(fileSet *file.FileSet, idx file.Idx) file.Position {
	return fileSet.Position(idx)
}

// walkExpression walks an expression node.
func walkExpression(expr ast.Expression, fileSet *file.FileSet, violations *[]Violation) {
	if expr == nil {
		return
	}

	switch e := expr.(type) {
	case *ast.Identifier:
		checkIdentifier(e, fileSet, violations)
	case *ast.CallExpression:
		walkNode(e, fileSet, violations)
	case *ast.DotExpression:
		walkNode(e, fileSet, violations)
	case *ast.BinaryExpression:
		walkExpression(e.Left, fileSet, violations)
		walkExpression(e.Right, fileSet, violations)
	case *ast.AssignExpression:
		walkExpression(e.Left, fileSet, violations)
		walkExpression(e.Right, fileSet, violations)
	case *ast.ConditionalExpression:
		walkExpression(e.Test, fileSet, violations)
		walkExpression(e.Consequent, fileSet, violations)
		walkExpression(e.Alternate, fileSet, violations)
	case *ast.UnaryExpression:
		walkExpression(e.Operand, fileSet, violations)
	case *ast.ArrayLiteral:
		for _, v := range e.Value {
			walkExpression(v, fileSet, violations)
		}
	case *ast.ObjectLiteral:
		for _, prop := range e.Value {
			// Property is an interface — handle concrete types
			switch p := prop.(type) {
			case *ast.PropertyKeyed:
				walkExpression(p.Key, fileSet, violations)
				walkExpression(p.Value, fileSet, violations)
			case *ast.PropertyShort:
				checkIdentifier(&p.Name, fileSet, violations)
				walkExpression(p.Initializer, fileSet, violations)
			case *ast.SpreadElement:
				walkExpression(p.Expression, fileSet, violations)
			}
		}
	case *ast.FunctionLiteral:
		walkStatement(e.Body, fileSet, violations)
	case *ast.ArrowFunctionLiteral:
		// ConciseBody can be ExpressionBody or BlockStatement
		switch body := e.Body.(type) {
		case *ast.BlockStatement:
			walkStatement(body, fileSet, violations)
		case *ast.ExpressionBody:
			walkExpression(body.Expression, fileSet, violations)
		}
	case *ast.SequenceExpression:
		for _, seq := range e.Sequence {
			walkExpression(seq, fileSet, violations)
		}
	case *ast.NewExpression:
		walkExpression(e.Callee, fileSet, violations)
		for _, arg := range e.ArgumentList {
			walkExpression(arg, fileSet, violations)
		}
	case *ast.BracketExpression:
		walkExpression(e.Left, fileSet, violations)
		// Flag bracket access with a literal member matching the blocklists,
		// e.g. obj["constructor"], obj[`__proto__`] or this["require"]. Scoped to
		// the member position (always a read), so legitimate property definitions
		// such as {"constructor": x} or a class method named constructor are
		// unaffected. String concatenation and char-code-built keys remain
		// statically uncatchable — this pairs with the runtime lockdown, not a
		// substitute.
		if name, idx, ok := literalKey(e.Member); ok {
			checkMember(e.Left, name, idx, fmt.Sprintf("[%q]", string(name)), fileSet, violations)
		}
		walkExpression(e.Member, fileSet, violations)
	case *ast.TemplateLiteral:
		// Tagged template: `tag`foo${x}`` has Tag set (H-12).
		if e.Tag != nil {
			walkExpression(e.Tag, fileSet, violations)
		}
		for _, expr := range e.Expressions {
			walkExpression(expr, fileSet, violations)
		}
	case *ast.SpreadElement:
		walkExpression(e.Expression, fileSet, violations)
	case *ast.AwaitExpression:
		walkExpression(e.Argument, fileSet, violations)
	case *ast.YieldExpression:
		walkExpression(e.Argument, fileSet, violations)
	case *ast.Optional:
		walkExpression(e.Expression, fileSet, violations)
	case *ast.OptionalChain:
		walkExpression(e.Expression, fileSet, violations)
	case *ast.ClassLiteral:
		walkClassBody(e, fileSet, violations)
	}
}

// walkStatement walks a statement node.
func walkStatement(stmt ast.Statement, fileSet *file.FileSet, violations *[]Violation) {
	if stmt == nil {
		return
	}

	switch s := stmt.(type) {
	case *ast.BlockStatement:
		for _, stmt := range s.List {
			walkStatement(stmt, fileSet, violations)
		}
	case *ast.ExpressionStatement:
		walkExpression(s.Expression, fileSet, violations)
	case *ast.ReturnStatement:
		walkExpression(s.Argument, fileSet, violations)
	case *ast.VariableStatement:
		for _, binding := range s.List {
			walkExpression(binding.Initializer, fileSet, violations)
		}
	case *ast.LexicalDeclaration:
		for _, binding := range s.List {
			walkExpression(binding.Initializer, fileSet, violations)
		}
	case *ast.IfStatement:
		walkExpression(s.Test, fileSet, violations)
		walkStatement(s.Consequent, fileSet, violations)
		walkStatement(s.Alternate, fileSet, violations)
	case *ast.ForStatement:
		walkExpression(s.Test, fileSet, violations)
		walkExpression(s.Update, fileSet, violations)
		walkStatement(s.Body, fileSet, violations)
	case *ast.ForInStatement:
		walkExpression(s.Source, fileSet, violations)
		walkStatement(s.Body, fileSet, violations)
	case *ast.ForOfStatement:
		walkExpression(s.Source, fileSet, violations)
		walkStatement(s.Body, fileSet, violations)
	case *ast.WhileStatement:
		walkExpression(s.Test, fileSet, violations)
		walkStatement(s.Body, fileSet, violations)
	case *ast.DoWhileStatement:
		walkExpression(s.Test, fileSet, violations)
		walkStatement(s.Body, fileSet, violations)
	case *ast.SwitchStatement:
		walkExpression(s.Discriminant, fileSet, violations)
		for _, cs := range s.Body {
			walkExpression(cs.Test, fileSet, violations)
			for _, stmt := range cs.Consequent {
				walkStatement(stmt, fileSet, violations)
			}
		}
	case *ast.TryStatement:
		walkStatement(s.Body, fileSet, violations)
		if s.Catch != nil {
			walkStatement(s.Catch.Body, fileSet, violations)
		}
		if s.Finally != nil {
			walkStatement(s.Finally, fileSet, violations)
		}
	case *ast.ThrowStatement:
		walkExpression(s.Argument, fileSet, violations)
	case *ast.FunctionDeclaration:
		if s.Function != nil {
			walkStatement(s.Function.Body, fileSet, violations)
		}
	case *ast.ClassDeclaration:
		if s.Class != nil {
			walkClassBody(s.Class, fileSet, violations)
		}
	case *ast.LabelledStatement:
		walkStatement(s.Statement, fileSet, violations)
	}
}

// walkClassBody walks the body of a class declaration/expression (H-12).
func walkClassBody(class *ast.ClassLiteral, fileSet *file.FileSet, violations *[]Violation) {
	if class == nil {
		return
	}
	if class.SuperClass != nil {
		walkExpression(class.SuperClass, fileSet, violations)
	}
	for _, prop := range class.Body {
		switch p := prop.(type) {
		case *ast.ClassStaticBlock:
			for _, stmt := range p.Block.List {
				walkStatement(stmt, fileSet, violations)
			}
		case *ast.MethodDefinition:
			walkExpression(p.Key, fileSet, violations)
			if p.Body != nil {
				walkStatement(p.Body.Body, fileSet, violations)
			}
		case *ast.FieldDefinition:
			walkExpression(p.Key, fileSet, violations)
			walkExpression(p.Initializer, fileSet, violations)
		}
	}
}
