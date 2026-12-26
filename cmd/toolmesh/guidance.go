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

package main

import (
	"context"
	"log/slog"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/guidance"
)

// guidanceReloadInterval is how often the files of the instructions and the
// skills are looked at. A change is put in force once two looks in a row
// agree on it, so it takes effect 5 to 10 seconds after it is saved.
const guidanceReloadInterval = 5 * time.Second

// guidanceSource names the files of the instructions and the skills.
func guidanceSource(cfg *config.Config) guidance.Source {
	return guidance.Source{InstructionsPath: cfg.InstructionsPath, SkillsDir: cfg.SkillsDir}
}

// guidanceHolder is where the instructions and the skills in force live: the
// MCP server.
type guidanceHolder interface {
	Guidance() *guidance.Set
	SetGuidance(set *guidance.Set)
}

// guidanceReloader puts the instructions and the skills in force at startup
// and whenever their files change. What cannot be used is logged and never
// stops ToolMesh: these are texts for models, and the tools work without
// them. While ToolMesh runs, a text that can no longer be used stays in force
// as it was, and one whose file was removed is gone.
type guidanceReloader struct {
	source guidance.Source
	server guidanceHolder
	logger *slog.Logger

	// prev is what the last look found, handled what was put in force last.
	prev, handled string
	// problems are those of the last load.
	problems []guidance.Problem
}

// startGuidance loads the instructions and the skills and returns the
// reloader that keeps them up to date.
func startGuidance(source guidance.Source, server guidanceHolder, logger *slog.Logger) *guidanceReloader {
	r := &guidanceReloader{source: source, server: server, logger: logger}
	snap := source.Look()
	r.prev = snap.Fingerprint()
	next, problems := snap.Load(nil)
	r.apply(next, problems, r.prev)
	return r
}

// run looks at the files every interval until ctx ends.
func (r *guidanceReloader) run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.poll()
		}
	}
}

// poll looks at the files once and loads them when they changed and the look
// before saw the same change, so that a file in the middle of being written
// is not taken. A file the system did not let ToolMesh read is tried again
// with every look.
func (r *guidanceReloader) poll() {
	snap := r.source.Look()
	cur := snap.Fingerprint()
	settled := cur == r.prev
	r.prev = cur
	unread := slices.ContainsFunc(r.problems, func(p guidance.Problem) bool { return p.Unread })
	if !settled || cur == r.handled && !unread {
		return
	}
	next, problems := snap.Load(r.server.Guidance())
	if r.source.Look().Fingerprint() == cur { // else a file changed while it was read
		r.apply(next, problems, cur)
	}
}

// apply puts next in force and logs what changed and what is wrong.
func (r *guidanceReloader) apply(next *guidance.Set, problems []guidance.Problem, fingerprint string) {
	changes := r.server.Guidance().Diff(next)
	if !changes.None() {
		r.server.SetGuidance(next)
		r.logger.Info("instructions and skills loaded, in force now",
			"instructionsChanged", changes.Instructions, "instructionsCharacters", utf8.RuneCountInString(next.Instructions()),
			"skills", len(next.Skills()), "added", changes.Added, "removed", changes.Removed, "changed", changes.Changed)
	}
	// A problem is not logged again when a file that could not be read is
	// tried again.
	for _, p := range problems {
		if slices.Contains(r.problems, p) && fingerprint == r.handled {
			continue
		}
		level, msg := slog.LevelError, "instructions or skill cannot be used"
		switch {
		case p.Warning:
			level, msg = slog.LevelWarn, "instructions or skills: check the file"
		case p.Kept:
			msg += "; the version loaded before stays in force"
		}
		r.logger.Log(context.Background(), level, msg, "file", p.Path, "line", p.Line, "reason", p.Text)
	}
	r.handled, r.problems = fingerprint, problems
}
