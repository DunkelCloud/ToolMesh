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
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"text/tabwriter"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/grantanchor"
	"github.com/DunkelCloud/ToolMesh/internal/grants"
	"github.com/DunkelCloud/ToolMesh/internal/ots"
)

// calendarTimeout bounds one request to a calendar: they answer within a
// second or two, and a calendar that hangs must not hold up the anchoring
// of every window. anchorTimeout bounds one request to an Esplora server,
// verifyDeadline all the requests of one "toolmesh proof verify".
const (
	calendarTimeout = 10 * time.Second
	anchorTimeout   = 30 * time.Second
	verifyDeadline  = 2 * time.Minute
)

// anchorUserAgent names ToolMesh to calendars and Esplora servers, without
// its version.
const anchorUserAgent = "ToolMesh"

// startGrantAnchoring opens the store of signed approvals in the data
// directory and starts anchoring them. It returns nil, and nothing is
// anchored, when TOOLMESH_GRANT_ANCHOR_CALENDARS is "none" or the store
// cannot be opened; approvals work either way.
func startGrantAnchoring(ctx context.Context, cfg *config.Config, auditStore audit.AuditStore, logger *slog.Logger) grants.ApprovalRecorder {
	if len(cfg.GrantAnchorCalendars) == 0 {
		logger.Info("signed approvals are not anchored (TOOLMESH_GRANT_ANCHOR_CALENDARS=none)")
		return nil
	}
	path := filepath.Join(cfg.DataDir, grantanchor.StoreFile)
	store, err := grantanchor.OpenStore(path)
	if err != nil {
		logger.Error("signed approvals are not anchored: their store cannot be opened", "path", path, "error", err)
		return nil
	}
	a := grantanchor.New(grantanchor.Options{
		Store:     store,
		Calendars: cfg.GrantAnchorCalendars,
		Client:    ots.NewClient(calendarTimeout, anchorUserAgent),
		Logger:    logger,
		Audit:     auditStore,
	})
	go a.Run(ctx)
	return a
}

// The subcommands of "toolmesh proof".
const (
	proofCmdList   = "list"
	proofCmdExport = "export"
	proofCmdVerify = "verify"
)

// Exit codes of "toolmesh proof".
const (
	proofOK       = 0
	proofFailed   = 1
	proofUsage    = 2
	proofNotYet   = 3
	proofListSize = 100
)

const proofUsageText = `Usage:
  toolmesh proof list   [-data-dir DIR] [-n N]
  toolmesh proof export [-data-dir DIR] [-out DIR] REQUEST_ID
  toolmesh proof verify [-esplora URL] RECORD [PROOF]

list    shows the signed approvals ToolMesh keeps and how far their anchors are.
export  writes REQUEST_ID.approval.txt, the record of the approval, and
        REQUEST_ID.approval.txt.ots, its OpenTimestamps proof.
verify  checks a record and its proof (default: RECORD.ots) without a running
        ToolMesh: the BIP-322 signature of the statement and, with -esplora,
        the Bitcoin blocks the proof reaches, for example
        -esplora https://blockstream.info/api

Exit status: 0 proven, 1 invalid, 2 usage, 3 not yet in Bitcoin or not checked.
`

// runProof runs "toolmesh proof". It needs no configuration and no running
// server, only the data directory or the exported files.
func runProof(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, proofUsageText)
		return proofUsage
	}
	switch args[0] {
	case proofCmdList:
		return proofList(args[1:], stdout, stderr)
	case proofCmdExport:
		return proofExport(args[1:], stdout, stderr)
	case proofCmdVerify:
		return proofVerify(args[1:], stdout, stderr)
	}
	_, _ = fmt.Fprint(stderr, proofUsageText)
	return proofUsage
}

func defaultDataDir() string {
	if d := os.Getenv("TOOLMESH_DATA_DIR"); d != "" {
		return d
	}
	return "/app/data"
}

// openProofStore opens the store of an existing data directory; it does not
// create one.
func openProofStore(dataDir string) (*grantanchor.Store, error) {
	path := filepath.Join(dataDir, grantanchor.StoreFile)
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("no signed approvals are kept in %s: %w", dataDir, err)
	}
	return grantanchor.OpenStore(path)
}

func proofList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toolmesh proof list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", defaultDataDir(), "the data directory of ToolMesh")
	n := fs.Int("n", proofListSize, "how many approvals to show, the newest first")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return proofUsage
	}
	store, err := openProofStore(*dataDir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return proofFailed
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	entries, err := store.Entries(ctx, *n)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return proofFailed
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "REQUEST\tAPPROVER\tAPPROVED AT\tANCHOR")
	for _, e := range entries {
		rec, err := grantanchor.ParseRecord(e.Record)
		if err != nil {
			_, _ = fmt.Fprintf(tw, "%s\t?\t?\tunreadable record: %v\n", e.GrantID, err)
			continue
		}
		state := "?"
		if p, err := store.ProofFor(ctx, e.GrantID); err == nil {
			state = anchorState(p)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.GrantID, rec.Field("Approver"), rec.ApprovedAt.UTC().Format(time.RFC3339), state)
	}
	_ = tw.Flush()
	return proofOK
}

// anchorState describes how far the anchor of an approval is.
func anchorState(p grantanchor.Proof) string {
	switch {
	case p.OTS == nil:
		return "not yet taken by a calendar"
	case len(p.Report.Bitcoin) > 0:
		heights := make([]uint64, 0, len(p.Report.Bitcoin))
		for _, b := range p.Report.Bitcoin {
			heights = append(heights, b.Height)
		}
		slices.Sort(heights)
		return fmt.Sprintf("in Bitcoin block %d as the calendars say; check with proof verify -esplora", heights[0])
	case !p.Window.CompleteAt.IsZero():
		return "not in Bitcoin; ToolMesh stopped asking the calendars"
	}
	return fmt.Sprintf("at %d calendars, waiting for Bitcoin", len(p.Report.Pending))
}

// requestID matches the ids of requests for kits.
var requestID = regexp.MustCompile(`^[a-z0-9]{1,64}$`)

func proofExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toolmesh proof export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", defaultDataDir(), "the data directory of ToolMesh")
	out := fs.String("out", ".", "the directory to write the files to")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		_, _ = fmt.Fprint(stderr, proofUsageText)
		return proofUsage
	}
	id := fs.Arg(0)
	if !requestID.MatchString(id) {
		_, _ = fmt.Fprintf(stderr, "%q is not a request id\n", id)
		return proofUsage
	}
	store, err := openProofStore(*dataDir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return proofFailed
	}
	defer func() { _ = store.Close() }()
	p, err := store.ProofFor(context.Background(), id)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return proofFailed
	}
	recordPath := filepath.Join(*out, id+".approval.txt")
	if err := os.WriteFile(recordPath, p.Entry.Record, 0o600); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return proofFailed
	}
	_, _ = fmt.Fprintf(stdout, "record  %s\n", recordPath)
	if p.OTS == nil {
		_, _ = fmt.Fprintln(stdout, "proof   none yet: no calendar has taken the approval; export again later")
		return proofNotYet
	}
	proofPath := recordPath + ".ots"
	if err := os.WriteFile(proofPath, p.OTS, 0o600); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return proofFailed
	}
	_, _ = fmt.Fprintf(stdout, "proof   %s (%s)\n", proofPath, anchorState(p))
	if len(p.Report.Bitcoin) == 0 {
		return proofNotYet
	}
	return proofOK
}

func proofVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toolmesh proof verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	esplora := fs.String("esplora", "", "an Esplora API to fetch Bitcoin block headers from, such as https://blockstream.info/api")
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 || fs.NArg() > 2 {
		_, _ = fmt.Fprint(stderr, proofUsageText)
		return proofUsage
	}
	recordPath := fs.Arg(0)
	proofPath := recordPath + ".ots"
	if fs.NArg() == 2 {
		proofPath = fs.Arg(1)
	}
	record, err := readLimited(recordPath, grantanchor.MaxRecordSize)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return proofFailed
	}
	proof, err := readLimited(proofPath, ots.MaxFileSize)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return proofFailed
	}
	var src ots.HeaderSource
	if *esplora != "" {
		src = ots.Esplora{Base: *esplora, Client: ots.NewClient(anchorTimeout, anchorUserAgent)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), verifyDeadline)
	defer cancel()
	v, err := grantanchor.Verify(ctx, record, proof, src)
	_, _ = fmt.Fprintf(stdout, "Record %s\n", recordPath)
	if v.Record.Statement != "" {
		r := v.Record
		_, _ = fmt.Fprintf(stdout, "  request      %s, kit %s\n", r.GrantID(), r.Field("Kit"))
		_, _ = fmt.Fprintf(stdout, "  approver     %s as the statement names it, address %s\n", r.Field("Approver"), r.Address)
		_, _ = fmt.Fprintf(stdout, "  approved at  %s, as ToolMesh recorded it from %s\n", r.ApprovedAt.UTC().Format(time.RFC3339), r.From)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "INVALID: %v\n", err)
		return proofFailed
	}
	_, _ = fmt.Fprintf(stdout, "  signature    valid: the key of %s signed the statement\n", v.Record.Address)
	_, _ = fmt.Fprintf(stdout, "Proof %s\n", proofPath)
	for _, b := range v.Report.Bitcoin {
		switch {
		case !b.Checked && b.Err != nil:
			_, _ = fmt.Fprintf(stdout, "  Bitcoin block %d: not checked: %v\n", b.Height, b.Err)
		case !b.Checked:
			_, _ = fmt.Fprintf(stdout, "  Bitcoin block %d: not checked; its merkle root must be %s (as block explorers show it); use -esplora or your own node\n",
				b.Height, explorerHex(b.MerkleRoot))
		case b.Err != nil:
			_, _ = fmt.Fprintf(stdout, "  Bitcoin block %d: DOES NOT MATCH: %v\n", b.Height, b.Err)
		default:
			_, _ = fmt.Fprintf(stdout, "  Bitcoin block %d: merkle root matches, block time %s\n", b.Height, b.Time.Format(time.RFC3339))
		}
	}
	for _, uri := range v.Report.Pending {
		_, _ = fmt.Fprintf(stdout, "  pending at %s: not yet in Bitcoin\n", uri)
	}
	if when, ok := v.Report.Earliest(); ok {
		_, _ = fmt.Fprintf(stdout, "PROVEN: this signed approval existed before %s.\n", when.Format(time.RFC3339))
		return proofOK
	}
	for _, b := range v.Report.Bitcoin {
		if b.Checked && b.Err != nil {
			_, _ = fmt.Fprintln(stdout, "INVALID: no Bitcoin block of the proof matches.")
			return proofFailed
		}
	}
	_, _ = fmt.Fprintln(stdout, "NOT YET PROVEN: the signature is valid, but no Bitcoin block of the proof was checked.")
	return proofNotYet
}

// explorerHex renders a merkle root in the byte order block explorers show.
func explorerHex(b []byte) string {
	r := slices.Clone(b)
	slices.Reverse(r)
	return hex.EncodeToString(r)
}

// readLimited reads a file of at most limit bytes.
func readLimited(path string, limit int) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a file the operator names on the command line
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, errors.New(path + ": file too large")
	}
	return b, nil
}
