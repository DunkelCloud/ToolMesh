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

// What an approver keeps of a kit. An entry can be left out in three ways:
// with the preset "without dangerous actions", with the checkbox of its
// backend, or with its own switch. This file keeps the three consistent and
// says which entries are granted. It has no part of the page in it, so that
// the Go tests can run it.
//
// The rule behind it: nothing the approver took out comes back unless the
// approver asks for it, by checking the backend, switching the entry on or
// going back to the kit as requested.
(function (root) {
  'use strict';

  // covers tells whether whoever holds the entry a may call every tool of
  // the entry b, as "bank" covers "bank:read" and a tool of bank.
  function covers(a, b) {
    if (a.kind === b.kind && a.entry === b.entry) return true;
    return a.kind !== 'tool' && (!a.backend || a.backend === b.backend) && (!a.access || a.access === b.access);
  }

  // select returns the selection for the entries of a request, with every
  // entry granted. given are the request's shares: its tools split by the
  // entries that cover them, absent when no entries overlap.
  function select(entries, given) {
    // One group per backend, in the order of the entries. The group without
    // a name holds the tools of no known backend.
    const groups = [];
    const groupOf = entries.map((e, i) => {
      const backend = e.backend || '';
      let g = groups.findIndex((x) => x.backend === backend);
      if (g < 0) g = groups.push({ backend, entries: [] }) - 1;
      groups[g].entries.push(i);
      return g;
    });
    const safe = entries.map((e) => e.effect !== 'dangerous' && e.effect !== 'all');

    let base = entries.map(() => true); // the preset chosen last
    let picked = base.slice();          // per entry, whatever its backend's checkbox says
    const out = new Set();              // the groups taken out with their checkbox
    const on = base.slice();            // per entry: granted
    let safeChosen = false;             // withoutDangerous() came after the last switch of an entry

    function refresh() {
      picked.forEach((p, i) => {
        on[i] = p && !out.has(groupOf[i]);
      });
    }

    const kept = (g) => groups[g].entries.filter((i) => on[i]).length;

    // coveredBy tells for each entry through which one its tools are granted
    // when those in mask are: itself, or another one that covers it, or -1.
    const coveredBy = (mask) => entries.map((e, i) => (mask[i] ? i : entries.findIndex((a, j) => mask[j] && covers(a, e))));

    // Without shares each entry stands for its own tools. The entries come
    // with the most far-reaching first, here and in the shares given.
    const shares = given && given.length ? given.slice().sort((a, b) => a.entries[0] - b.entries[0]) : entries.map((e, i) => ({
      entries: entries.map((a, j) => j).filter((j) => j === i || covers(entries[j], e)),
      tools: e.tools || 0,
      new: e.new || 0,
    }));

    return {
      // on tells for each entry whether it is granted. The array stays the
      // same, its values change.
      on,
      groups,
      coveredBy,
      shares,

      // count tells how many tools are granted when the entries in mask are,
      // how many of them are new to the user and how many there are in all;
      // for the group g only, when given. Each tool counts once, in by under
      // the most far-reaching effect it is granted with.
      count(mask, g) {
        const n = { tools: 0, fresh: 0, all: 0, by: {} };
        shares.forEach((s) => {
          if (g !== undefined && !s.entries.some((i) => groupOf[i] === g)) return;
          n.all += s.tools;
          const i = s.entries.find((k) => mask[k]);
          if (i === undefined) return;
          n.tools += s.tools;
          n.fresh += s.new;
          n.by[entries[i].effect] = (n.by[entries[i].effect] || 0) + s.tools;
        });
        return n;
      },

      // byBackend tells whether the kit can be narrowed by backend: it
      // names several, and no entry covers every backend. With such an entry
      // a backend taken out would still be covered.
      byBackend: groups.length > 1 && entries.every((e) => e.kind === 'tool' || !!e.backend),

      // hasSafe tells whether the kit is something else without its
      // dangerous entries, and not nothing.
      hasSafe: safe.some((v) => !v) && safe.some(Boolean),

      // state of a group: 'on', 'off' or 'some' of what its entries stand for
      // is granted. An entry switched off that another one covers is granted.
      state(g) {
        const by = coveredBy(on);
        const n = groups[g].entries.filter((i) => by[i] >= 0).length;
        return n === 0 ? 'off' : n === groups[g].entries.length ? 'on' : 'some';
      },

      // all goes back to the kit as requested.
      all() {
        base = entries.map(() => true);
        picked = base.slice();
        out.clear();
        safeChosen = false;
        refresh();
      },

      // withoutDangerous leaves the dangerous entries out. Backends taken
      // out and entries switched off stay out.
      withoutDangerous() {
        base = safe.slice();
        picked = picked.map((p, i) => p && safe[i]);
        safeChosen = true;
        refresh();
      },

      // safeMask is what withoutDangerous would grant now.
      safeMask: () => on.map((v, i) => v && safe[i]),

      // setEntry switches one entry. An entry of a backend that was taken
      // out comes back alone.
      setEntry(i, granted) {
        const g = groupOf[i];
        if (out.delete(g)) {
          groups[g].entries.forEach((j) => {
            picked[j] = false;
          });
        }
        picked[i] = granted;
        safeChosen = false;
        refresh();
      },

      // toggleBackend takes a group out when any of its entries is granted.
      // Otherwise the group comes back with the entries it had, or, when it
      // had none, with those of the preset, or else with all.
      toggleBackend(g) {
        const members = groups[g].entries;
        if (kept(g) > 0) {
          out.add(g);
        } else {
          out.delete(g);
          if (!members.some((i) => picked[i])) {
            const some = members.some((i) => base[i]);
            members.forEach((i) => {
              picked[i] = some ? base[i] : true;
            });
          }
        }
        refresh();
      },

      // preset names the choice the entries granted amount to: 'all',
      // 'safe' or 'custom'. With entries switched off, it is 'safe' only when
      // the approver chose that afterwards.
      preset() {
        if (on.every(Boolean)) return 'all';
        const none = !on.some(Boolean);
        const dangerous = on.some((v, i) => v && !safe[i]);
        if (!this.hasSafe || none || dangerous) return 'custom';
        const whole = on.every((v, i) => v === (safe[i] && !out.has(groupOf[i])));
        return safeChosen || whole ? 'safe' : 'custom';
      },

      // snapshot is a copy of the choice that later changes do not touch: what
      // a statement was written for.
      snapshot() {
        return { on: on.slice(), preset: this.preset(), states: groups.map((g, k) => this.state(k)) };
      },

      // summary lists the groups a snapshot grants, with part set for one
      // granted in part, and those it leaves out, each with its entries
      // granted or left out.
      summary(kept) {
        const list = (left) => groups.map((g, k) => ({ g, state: kept.states[k] }))
          .filter((x) => (x.state === 'off') === left)
          .map((x) => ({
            backend: x.g.backend,
            part: x.state === 'some',
            entries: x.g.entries.filter((i) => kept.on[i] !== left).map((i) => entries[i].entry),
          }));
        return { granted: list(false), left: list(true) };
      },
    };
  }

  root.ToolMeshSelection = { select };
})(typeof window !== 'undefined' ? window : globalThis);
