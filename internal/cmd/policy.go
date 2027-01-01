// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/carabiner-dev/termtable"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/envelope"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/index"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	grpIndex  = "index"
	grpSearch = "search"
	grpOutput = "output"

	// formatURI writes the locators of the materials found, one per line.
	formatURI = "uri"

	// formatJSON writes the index entries of the materials found.
	formatJSON = "json"
)

// policyFindFormats are the formats the materials found can be written in.
var policyFindFormats = []string{formatTTY, formatJSON, formatURI}

var policyFindFlagGroups = []flagGroup{
	{ID: grpEvidence, Title: "Attestations to Find Policies For:"},
	{ID: grpSearch, Title: "Search Criteria:"},
	{ID: grpIndex, Title: "Policy Index:"},
	{ID: grpOutput, Title: "Output:"},
}

// policyFindOptions are the options of the policy find command.
type policyFindOptions struct {
	// Index is the index to search: an OCI reference or a file.
	Index string

	// IndexSigners are the identities allowed to have signed the index.
	// The index of the community policies is pinned to its publisher
	// when there are none.
	IndexSigners []string

	// AttestationFiles are attestations to find policies for.
	AttestationFiles []string

	// Subject and Collectors find policies for the attestations of a
	// subject: a digest (algo:value) or the path of a file to hash,
	// and the init strings of the repositories to fetch them from.
	Subject    string
	Collectors []string

	// PredicateTypes are predicate types to find policies for. ExactTypes
	// turns off matching them by version.
	PredicateTypes []string
	ExactTypes     bool

	// IDs selects the materials with one of these IDs, exactly.
	IDs []string

	Kinds      []string
	Frameworks []string
	Controls   []string
	Signed     bool

	// Format is the output format, one of policyFindFormats.
	Format string
}

// AddFlags adds the flags of the command.
func (o *policyFindOptions) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringSliceVarP(
		&o.AttestationFiles, "attestation", "a", []string{}, "attestations to find policies for",
	)
	cmd.Flags().StringVarP(
		&o.Subject, "subject", "s", "", "find policies for the attestations of a subject: a hash (algo:value) or the path to a file",
	)
	cmd.Flags().StringSliceVarP(
		&o.Collectors, "collector", "c", []string{}, "attestation collectors to fetch the attestations of the subject from",
	)
	cmd.Flags().StringSliceVarP(
		&o.PredicateTypes, "type", "t", []string{}, "predicate types to find policies for",
	)
	cmd.Flags().BoolVar(
		&o.ExactTypes, "exact-types", false, "match predicate types as written, not by version",
	)
	cmd.Flags().StringSliceVar(
		&o.IDs, "id", []string{}, "find the materials with an ID, exactly",
	)
	cmd.Flags().StringSliceVarP(
		&o.Kinds, "kind", "k", []string{}, fmt.Sprintf("kinds of material to find %v", index.KindNames()),
	)
	cmd.Flags().StringSliceVar(
		&o.Frameworks, "framework", []string{}, "find what checks controls of a framework, by its ID",
	)
	cmd.Flags().StringSliceVar(
		&o.Controls, "control", []string{}, "find what checks a control, by its label or the start of it (OSPS-AC-03, OSPS-AC)",
	)
	cmd.Flags().BoolVar(
		&o.Signed, "signed", false, "find only signed materials",
	)
	cmd.Flags().StringVar(
		&o.Index, "index", index.CommunityReference, "policy index to search: an OCI reference or a file",
	)
	cmd.Flags().StringSliceVar(
		&o.IndexSigners, "index-signer", []string{}, "identities allowed to have signed the index (default: the publisher of the community policies, for their index)",
	)
	cmd.Flags().StringVarP(
		&o.Format, "format", "f", formatTTY, fmt.Sprintf("output format %v", policyFindFormats),
	)

	groupFlags(cmd, grpEvidence, "attestation", "subject", "collector")
	groupFlags(cmd, grpSearch, "type", "exact-types", "id", "kind", "framework", "control", "signed")
	groupFlags(cmd, grpIndex, "index", "index-signer")
	groupFlags(cmd, grpOutput, "format")
	registerFlagGroups(cmd, policyFindFlagGroups...)
}

// Validate checks the options.
func (o *policyFindOptions) Validate() error {
	errs := []error{}
	if o.Index == "" {
		errs = append(errs, errors.New("no policy index specified"))
	}
	if !slices.Contains(policyFindFormats, o.Format) {
		errs = append(errs, fmt.Errorf("invalid format %q, use one of %v", o.Format, policyFindFormats))
	}
	for _, k := range o.Kinds {
		if _, ok := index.KindByName(k); !ok {
			errs = append(errs, fmt.Errorf("unknown kind %q, use one of %v", k, index.KindNames()))
		}
	}
	if len(o.Collectors) > 0 && o.Subject == "" {
		errs = append(errs, errors.New("collectors fetch the attestations of a subject, name it with --subject"))
	}
	if o.Subject != "" && len(o.Collectors) == 0 {
		errs = append(errs, errors.New("no collectors to fetch the attestations of the subject from, use --collector"))
	}
	return errors.Join(errs...)
}

func addPolicy(parentCmd *cobra.Command) {
	cmd := &cobra.Command{
		Short:             "find policies to evaluate and see what they check",
		Use:               "policy",
		PersistentPreRunE: initLogging,
	}
	cmd.AddCommand(newPolicyFindCommand())
	cmd.AddCommand(newPolicyShowCommand())
	parentCmd.AddCommand(cmd)
}

func newPolicyFindCommand() *cobra.Command {
	opts := &policyFindOptions{Format: formatTTY}
	cmd := &cobra.Command{
		Short: "find the policies that can evaluate an attestation",
		Long: fmt.Sprintf(`
%s

Finds policies, policy sets and policy groups in a policy index: a
searchable description of a collection of policies, published with it.

Hand it attestations and it finds what can evaluate them, by the types of
their predicates:

  ampel policy find --attestation sbom.intoto.json

Or name a subject and where its attestations are stored, as in verify, to
find what can be checked about it:

  ampel policy find --subject sha256:6c3b... --collector jsonl:attestations.jsonl

Predicate types are matched by version: an attestation carrying results@v1.6.7
finds the policies written for results@v1. Use --type to name predicate
types instead of reading them from attestations, and --exact-types to match
them as written.

Words after the flags are searched in the ID, name, description, path and
tenet titles of each material, and the other flags narrow the results by
ID, kind, framework and control:

  ampel policy find sbom author
  ampel policy find --kind group --control OSPS-VM

The table lists what was found with the context values each material
requires. --format uri writes the locators instead, pinned to the commit
that was indexed, ready to hand to verify:

  ampel verify --policy "$(ampel policy find --format uri --id slsa-build-type)" ...

The index of the community policies is searched by default (%s),
and only when it is signed by the workflow that publishes it. --index names
another index, as an OCI reference or a file, and --index-signer the
identities allowed to have signed it.
`, AmpelBanner("policy find"), index.CommunityReference),
		Use:  "find [flags] [words...]",
		Args: cobra.ArbitraryArgs,
		RunE: func(c *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}
			c.SilenceUsage = true
			return opts.Run(c.Context(), args, c.OutOrStdout(), c.ErrOrStderr())
		},
	}
	opts.AddFlags(cmd)
	return cmd
}

// Run finds the materials the options select and writes them to stdout.
// What is not a result goes to stderr: the predicate types read from the
// attestations and the description of the index.
func (o *policyFindOptions) Run(ctx context.Context, words []string, stdout, stderr io.Writer) error {
	query := &index.Query{
		Text:          strings.Join(words, " "),
		ExactTypes:    o.ExactTypes,
		Frameworks:    o.Frameworks,
		ControlLabels: o.Controls,
	}
	for _, k := range o.Kinds {
		kind, _ := index.KindByName(k) // Validate refuses the others
		query.Kinds = append(query.Kinds, kind)
	}
	if o.Signed {
		signed := true
		query.Signed = &signed
	}
	for _, t := range o.PredicateTypes {
		query.PredicateTypes = append(query.PredicateTypes, attestation.PredicateType(t))
	}

	if o.readsAttestations() {
		types, err := o.attestationTypes(ctx)
		if err != nil {
			return err
		}
		// With no types the query would select every material, which
		// is not what was asked about these attestations.
		if len(types) == 0 {
			return errors.New("no attestations found to find policies for")
		}
		fmt.Fprintf(stderr, "predicate types in the attestations: %s\n", joinTypes(types)) //nolint:errcheck // a status line
		query.PredicateTypes = append(query.PredicateTypes, types...)
	}

	idx, verification, err := index.Read(ctx, o.Index, &index.ReadOptions{Signers: o.IndexSigners})
	if err != nil {
		return err
	}
	fmt.Fprintln(stderr, index.Summary(idx, verification)) //nolint:errcheck // a status line

	found := index.Search(idx, query)
	if len(o.IDs) > 0 {
		found = slices.DeleteFunc(found, func(e *papi.IndexEntry) bool {
			return !slices.Contains(o.IDs, e.GetId())
		})
	}
	switch o.Format {
	case formatJSON:
		return writePolicyEntriesJSON(stdout, found)
	case formatURI:
		for _, e := range found {
			if _, err := fmt.Fprintln(stdout, index.Locator(e)); err != nil {
				return err
			}
		}
		return nil
	default:
		return writePolicyEntriesTable(stdout, found, 0)
	}
}

// readsAttestations reports if the options name attestations to find
// policies for.
func (o *policyFindOptions) readsAttestations() bool {
	return len(o.AttestationFiles) > 0 || o.Subject != ""
}

// attestationTypes returns the predicate types of the attestations in the
// options: those in the files and those the collectors have of the subject,
// each type once, sorted.
//
// Signatures are not verified: an attestation is only read for the type of
// its predicate, to find what could evaluate it. Evaluating it is where it
// has to be trusted.
func (o *policyFindOptions) attestationTypes(ctx context.Context) ([]attestation.PredicateType, error) {
	var envelopes []attestation.Envelope
	if len(o.AttestationFiles) > 0 {
		parsed, err := envelope.Parsers.ParseFiles(o.AttestationFiles)
		if err != nil {
			return nil, fmt.Errorf("reading attestations: %w", err)
		}
		envelopes = append(envelopes, parsed...)
	}

	if o.Subject != "" {
		subj, err := subjectDescriptor(o.Subject)
		if err != nil {
			return nil, err
		}
		if err := loadRepositoryTypes(); err != nil {
			return nil, fmt.Errorf("loading repository collector types: %w", err)
		}
		agent, err := collector.New()
		if err != nil {
			return nil, fmt.Errorf("creating the collector: %w", err)
		}
		for _, init := range o.Collectors {
			if err := agent.AddRepositoryFromString(init); err != nil {
				return nil, fmt.Errorf("adding collector %q: %w", init, err)
			}
		}
		// As the verifier looks for evidence by default: a git object's id
		// and the plain hash it is are the same digest.
		fetched, err := agent.FetchAttestationsBySubject(
			ctx, []attestation.Subject{subj}, collector.WithGitDigestEquivalence(true),
		)
		if err != nil {
			return nil, fmt.Errorf("collecting the attestations of the subject: %w", err)
		}
		envelopes = append(envelopes, fetched...)
	}

	seen := map[attestation.PredicateType]struct{}{}
	types := []attestation.PredicateType{}
	for _, env := range envelopes {
		if env == nil || env.GetStatement() == nil {
			continue
		}
		t := env.GetStatement().GetPredicateType()
		if _, ok := seen[t]; ok || t == "" {
			continue
		}
		seen[t] = struct{}{}
		types = append(types, t)
	}
	slices.Sort(types)
	return types, nil
}

func joinTypes(types []attestation.PredicateType) string {
	names := make([]string, 0, len(types))
	for _, t := range types {
		names = append(names, string(t))
	}
	return strings.Join(names, ", ")
}

// requiredContext returns the names of the context values a material has
// to be given to be evaluated, sorted.
func requiredContext(e *papi.IndexEntry) []string {
	names := []string{}
	for name, val := range e.GetContext() {
		if val.GetRequired() {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// writePolicyEntriesTable lists entries in a table, a line per entry, with
// the context values each requires. The table fits the terminal: names and
// paths are shortened when they do not fit, kinds and IDs never are.
// Written to a pipe or a file nothing is shortened. A width other than
// zero sets the width of the table instead.
func writePolicyEntriesTable(w io.Writer, entries []*papi.IndexEntry, width int) error {
	if len(entries) == 0 {
		_, err := fmt.Fprintln(w, "No policy materials found.")
		return err
	}

	// Up to the whole terminal, or the width asked for.
	size := termtable.WithMaxWidthPercent(100)
	if width > 0 {
		size = termtable.WithTargetWidth(width)
	}
	t := termtable.NewTable(termtable.WithTableStyle("border: none"), size)

	header := t.AddHeader(termtable.WithRowBorderBottom(termtable.BorderEdgeSolid))
	for _, title := range []string{"KIND", "ID", "NAME", "REQUIRES", "PATH"} {
		header.AddCell(termtable.WithContent(title), termtable.WithBold())
	}

	var kindWidth, idWidth int
	for _, e := range entries {
		kind := index.KindName(e.GetKind())
		kindWidth = max(kindWidth, termtable.DisplayWidth(kind))
		idWidth = max(idWidth, termtable.DisplayWidth(e.GetId()))

		row := t.AddRow()
		row.AddCell(termtable.WithContent(kind), termtable.WithSingleLine())
		row.AddCell(termtable.WithContent(e.GetId()), termtable.WithSingleLine())
		row.AddCell(termtable.WithContent(e.GetName()), termtable.WithSingleLine())
		row.AddCell(termtable.WithContent(strings.Join(requiredContext(e), ", ")), termtable.WithSingleLine())
		// A path is told apart by its ends: the directory and the file
		row.AddCell(
			termtable.WithContent(e.GetPath()), termtable.WithSingleLine(),
			termtable.WithTrimPosition(termtable.TrimMiddle),
		)
	}

	// The kind and the ID are what a result is picked by: never
	// shortened. The other columns give way.
	t.Column(0).SetMin(kindWidth)
	t.Column(1).SetMin(idWidth)

	_, err := t.WriteTo(w)
	return err
}

// writePolicyEntriesJSON writes entries as a JSON array, formatted the
// same way every time: protojson varies its whitespace between builds.
func writePolicyEntriesJSON(w io.Writer, entries []*papi.IndexEntry) error {
	items := make([]json.RawMessage, 0, len(entries))
	for _, e := range entries {
		data, err := protojson.Marshal(e)
		if err != nil {
			return fmt.Errorf("marshaling entry %s: %w", e.GetPath(), err)
		}
		items = append(items, data)
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return fmt.Errorf("marshaling entries: %w", err)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return fmt.Errorf("indenting entries: %w", err)
	}
	out.WriteByte('\n')
	_, err = w.Write(out.Bytes())
	return err
}
