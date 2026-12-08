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

package openapi2dadl

// HTTP methods, upper case as DADL writes them.
const (
	methodGet     = "GET"
	methodPut     = "PUT"
	methodPost    = "POST"
	methodDelete  = "DELETE"
	methodPatch   = "PATCH"
	methodHead    = "HEAD"
	methodOptions = "OPTIONS"
	methodTrace   = "TRACE"
)

// DADL parameter types.
const (
	typeString  = "string"
	typeInteger = "integer"
	typeNumber  = "number"
	typeBoolean = "boolean"
	typeArray   = "array"
	typeObject  = "object"
)

// Parameter locations.
const (
	inPath   = "path"
	inQuery  = "query"
	inHeader = "header"
	inBody   = "body"
	inCookie = "cookie"
)

// Verbs of path names.
const (
	verbList = "list"
	verbGet  = "get"
)

// Access classes the method rule gives.
const (
	accessRead      = "read"
	accessWrite     = "write"
	accessDangerous = "dangerous"
)

// Pagination notes and values.
const (
	paginationNone    = "none"
	paginationInherit = "inherit"
)

// mediaJSON is the JSON media type.
const mediaJSON = "application/json"
