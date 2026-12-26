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
	"context"
	"net/http"

	"github.com/DunkelCloud/ToolMesh/internal/guidance"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// Methods the endpoint has while there are skills (SEP-2640): the two of the
// extension, and those of the resources capability it builds on.
const (
	methodSkillsList            = "skills/list"
	methodSkillsGet             = "skills/get"
	methodResourcesList         = "resources/list"
	methodResourceTemplatesList = "resources/templates/list"
	methodResourcesRead         = "resources/read"
)

const (
	// extensionSkills is the identifier of the extension.
	extensionSkills = "io.modelcontextprotocol/skills"

	jsonKeyURI      = "uri"
	jsonKeyMIMEType = "mimeType"

	// maxEchoedURILen bounds a uri that is repeated to the caller. The
	// address of a skill's file is shorter.
	maxEchoedURILen = 1024
)

// SetGuidance puts the instructions and the skills of the operator in force,
// in place of the ones loaded before; nil means there are none. Every
// authenticated caller gets them. A request already running finishes on the
// set it started with.
func (s *Server) SetGuidance(set *guidance.Set) {
	s.guidance.Store(set)
}

// Guidance returns the instructions and the skills in force.
func (s *Server) Guidance() *guidance.Set {
	return s.guidance.Load()
}

// describe adds to an answer that opens a session, or stands in for one,
// what the endpoint can do and the instructions of the operator.
func (s *Server) describe(result map[string]any) map[string]any {
	set := s.Guidance()
	// Tools, and no notification when their list changes.
	capabilities := map[string]any{"tools": map[string]any{"listChanged": false}}
	if len(set.Skills()) > 0 {
		capabilities["resources"] = map[string]any{}
		capabilities["extensions"] = map[string]any{extensionSkills: map[string]any{}}
	}
	result["capabilities"] = capabilities
	if text := set.Instructions(); text != "" {
		result["instructions"] = text
	}
	return result
}

// serveSkills answers the methods the endpoint has because of the skills. It
// reports false, and has written nothing, for any other method and for all
// of them when there is no skill: the capabilities name none of them then.
func (s *Server) serveSkills(w http.ResponseWriter, ctx context.Context, req *jsonRPCRequest) bool {
	set := s.Guidance()
	if len(set.Skills()) == 0 {
		return false
	}
	switch req.Method {
	case methodSkillsList:
		s.writeGuidance(w, ctx, req, map[string]any{"skills": set.Skills()})
	case methodSkillsGet:
		uri, _ := paramsObject(req)[jsonKeyURI].(string)
		skill, ok := set.Skill(uri)
		if !ok {
			s.writeNotFound(w, req, "Skill", uri)
			return true
		}
		s.writeGuidance(w, ctx, req, map[string]any{"skill": skill})
	case methodResourcesList:
		// The other files are found through their skill.
		resources := make([]map[string]any, 0, len(set.Skills()))
		for _, skill := range set.Skills() {
			file, _ := set.File(skill.URI)
			resources = append(resources, map[string]any{
				jsonKeyURI:           skill.URI,
				jsonKeyName:          skill.Name(),
				schemaKeyDescription: skill.Description(),
				jsonKeyMIMEType:      file.MIMEType,
				"size":               len(file.Text),
			})
		}
		s.writeGuidance(w, ctx, req, map[string]any{"resources": resources})
	case methodResourceTemplatesList:
		s.writeGuidance(w, ctx, req, map[string]any{"resourceTemplates": []any{}})
	case methodResourcesRead:
		uri, _ := paramsObject(req)[jsonKeyURI].(string)
		file, ok := set.File(uri)
		if !ok {
			s.writeNotFound(w, req, "Resource", uri)
			return true
		}
		user := ""
		if uc := userctx.FromContext(ctx); uc != nil {
			user = uc.UserID
		}
		s.logger.InfoContext(ctx, "skill file read", jsonKeyURI, file.URI, "user", user)
		s.writeGuidance(w, ctx, req, map[string]any{"contents": []any{map[string]any{
			jsonKeyURI:      file.URI,
			jsonKeyMIMEType: file.MIMEType,
			contentKeyText:  file.Text,
		}}})
	default:
		return false
	}
	return true
}

// writeNotFound answers a request for a uri that none of the skills has. The
// protocol asks for the uri in the data of the error; one too long to be the
// address of a skill's file is left out.
func (s *Server) writeNotFound(w http.ResponseWriter, req *jsonRPCRequest, what, uri string) {
	message := what + " not found: " + echoValue(uri)
	s.logger.Debug("mcp error response", "id", req.ID, "code", codeInvalidParams, "message", message)
	envelope := jsonRPCErrorEnvelope(req.ID, codeInvalidParams, message)
	if len(uri) <= maxEchoedURILen {
		envelope[outcomeError].(map[string]any)["data"] = map[string]any{jsonKeyURI: uri}
	}
	writeJSON(w, rpcErrorStatus(req.era, codeInvalidParams), envelope)
}

// writeGuidance writes a result with skills or files of them. The extension
// asks for the type and the cache hints of its two methods in every revision,
// the resources capability only in the stateless one.
func (s *Server) writeGuidance(w http.ResponseWriter, ctx context.Context, req *jsonRPCRequest, result map[string]any) {
	if req.era == eraStateless || req.Method == methodSkillsList || req.Method == methodSkillsGet {
		cacheable(result)[resultKeyResultType] = resultTypeComplete
	}
	s.writeLargeResult(w, ctx, req, result)
}
