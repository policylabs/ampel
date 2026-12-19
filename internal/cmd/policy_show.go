// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/glamour/styles"
	"github.com/fatih/color"
	"github.com/policylabs/policy"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/index"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/policylabs/ampel/pkg/verifier"
)

const (
	// formatMarkdown writes the description of a policy as the markdown
	// document the terminal output is rendered from.
	formatMarkdown = "markdown"

	// showMaxWidth is the widest the description of a policy is rendered:
	// prose wider than this is hard to read.
	showMaxWidth = 100

	// showDefaultWidth is the width used when the output is not a
	// terminal.
	showDefaultWidth = 80
)

// ansiSequence matches the escape sequences that style terminal output.
var ansiSequence = regexp.MustCompile(`\x1b\[[0-9;]*m`)

var policyShowFormats = []string{formatTTY, formatMarkdown, formatJSON}

type policyShowOptions struct {
	// Format is the output format, one of policyShowFormats.
	Format string

	// Width is the width to render at. Zero is the width of the terminal.
	Width int
}

func (o *policyShowOptions) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(
		&o.Format, "format", "f", formatTTY, fmt.Sprintf("output format %v", policyShowFormats),
	)
	cmd.Flags().IntVar(
		&o.Width, "width", 0, "width to render at (default: the width of the terminal)",
	)
}

func (o *policyShowOptions) Validate() error {
	var errs []error
	if !slices.Contains(policyShowFormats, o.Format) {
		errs = append(errs, fmt.Errorf("unknown format %q, expected one of %v", o.Format, policyShowFormats))
	}
	if o.Width < 0 {
		errs = append(errs, errors.New("the width cannot be negative"))
	}
	return errors.Join(errs...)
}

func newPolicyShowCommand() *cobra.Command {
	opts := &policyShowOptions{Format: formatTTY}
	cmd := &cobra.Command{
		Short:   "show what a policy checks and how to use it",
		Use:     "show [flags] policy",
		Aliases: []string{"view"},
		Example: `  ampel policy show policy.json
  ampel policy show git+https://github.com/policylabs/policies#slsa/slsa-build-type.json
  ampel policy show "$(ampel policy find --format uri --id slsa-build-type)"`,
		Long: fmt.Sprintf(`
%s

Shows a policy, a policy set or a policy group: what it is for, the
attestations it evaluates, the context values it takes, the controls it
checks and a command line to evaluate it.

The policy is named as verify names it: the path of a file, or a locator
such as those "ampel policy find --format uri" prints. Policies a set or a
group pulls in from somewhere else are fetched, so what is shown is what
would be evaluated.

Descriptions are markdown and are rendered in the terminal. Use
--format markdown for the document itself, for example to write the page
of a policy, and --format json for the data.
`, AmpelBanner("policy show")),
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}
			c.SilenceUsage = true
			return opts.Run(args[0], c.OutOrStdout())
		},
	}
	opts.AddFlags(cmd)
	return cmd
}

// Run loads the policy at a location and writes what it is.
func (o *policyShowOptions) Run(location string, stdout io.Writer) error {
	// Signatures are verified when there are any: the signers are part
	// of what is shown. A policy that is not signed is shown all the
	// same, nothing is evaluated here.
	set, pcy, grp, verification, err := policy.NewCompiler().CompileVerifyLocation(location)
	if err != nil {
		return fmt.Errorf("reading policy: %w", verifier.ExplainLoadError(err))
	}
	entry, err := index.Describe(set, pcy, grp, verification)
	if err != nil {
		return fmt.Errorf("describing policy: %w", err)
	}

	if o.Format == formatJSON {
		return writePolicyEntriesJSON(stdout, []*papi.IndexEntry{entry})
	}

	doc := newPolicyDocument(location, entry, set, pcy, grp)
	if o.Format == formatMarkdown {
		_, err := io.WriteString(stdout, doc.Markdown())
		return err
	}
	return doc.Render(stdout, o.Width)
}

// policyDocument is what is shown of a policy, a policy set or a policy
// group: a markdown document that ends with a command line to evaluate it.
type policyDocument struct {
	// Body is the markdown of everything but the command line.
	Body string

	// Command holds the lines of the command line, which are kept out of
	// the markdown rendered for a terminal: a renderer wraps long lines,
	// and a wrapped command line cannot be pasted.
	Command []string

	// Note is the markdown that follows the command line.
	Note string
}

// Markdown returns the whole document.
func (d *policyDocument) Markdown() string {
	return d.Body + "```shell\n" + strings.Join(d.Command, "\n") + "\n```\n\n" + d.Note
}

// Render writes the document for a terminal: the markdown rendered at a
// width, zero for that of the terminal, and the command line as it is.
func (d *policyDocument) Render(w io.Writer, width int) error {
	if err := renderMarkdown(w, d.Body, width); err != nil {
		return err
	}
	for _, line := range d.Command {
		// Indented as the renderer indents a block of code
		if _, err := fmt.Fprintln(w, "    "+line); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	return renderMarkdown(w, d.Note, width)
}

// renderMarkdown writes a markdown document for a terminal: styled when
// the output is one that takes colors, plain when it is a pipe or a file
// or when colors are turned off. A width of zero is that of the terminal.
func renderMarkdown(w io.Writer, doc string, width int) error {
	style := styles.NoTTYStyle
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if width == 0 {
			if cols, _, err := term.GetSize(int(f.Fd())); err == nil {
				width = min(cols, showMaxWidth)
			}
		}
		if !color.NoColor {
			style = styles.AutoStyle
		}
	}
	if width == 0 {
		width = showDefaultWidth
	}

	renderer, err := glamour.NewTermRenderer(
		glamour.WithStandardStyle(style), glamour.WithWordWrap(width),
	)
	if err != nil {
		return fmt.Errorf("creating markdown renderer: %w", err)
	}
	out, err := renderer.Render(doc)
	if err != nil {
		return fmt.Errorf("rendering: %w", err)
	}
	// The renderer pads every line to the width and surrounds the
	// document with empty lines
	lines := strings.Split(out, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
		// A styled line of nothing but spaces is an empty line
		if strings.TrimSpace(ansiSequence.ReplaceAllString(lines[i], "")) == "" {
			lines[i] = ""
		}
	}
	_, err = io.WriteString(w, strings.Trim(strings.Join(lines, "\n"), "\n")+"\n\n")
	return err
}

// newPolicyDocument writes what a compiled policy, set or group is: its
// name and description as its author wrote them, followed by the data a
// user needs to run it. The entry is the description of the material (see
// index.Describe), which accounts for everything a set or a group contains.
func newPolicyDocument(
	location string, entry *papi.IndexEntry, set *papi.PolicySet, pcy *papi.Policy, grp *papi.PolicyGroup,
) *policyDocument {
	var b strings.Builder

	title := entry.GetName()
	if title == "" {
		title = entry.GetId()
	}
	if title == "" {
		title = location
	}
	fmt.Fprintf(&b, "# %s\n\n", mdLine(title))

	// What it is, in a line: policy slsa-build-type, version 3
	kind := index.KindName(entry.GetKind())
	switch entry.GetKind() {
	case papi.MaterialKind_MATERIAL_KIND_POLICY_SET:
		kind = "Policy set"
	case papi.MaterialKind_MATERIAL_KIND_POLICY_GROUP:
		kind = "Policy group"
	case papi.MaterialKind_MATERIAL_KIND_POLICY:
		kind = "Policy"
	case papi.MaterialKind_MATERIAL_KIND_UNSPECIFIED:
	}
	b.WriteString(kind)
	if id := entry.GetId(); id != "" {
		fmt.Fprintf(&b, " `%s`", id)
	}
	if v := entry.GetVersion(); v != 0 {
		fmt.Fprintf(&b, ", version %d", v)
	}
	b.WriteString("\n\n")

	if desc := strings.TrimSpace(entry.GetDescription()); desc != "" {
		b.WriteString(desc)
		b.WriteString("\n\n")
	}

	writeFacts(&b, entry, set, pcy, grp)
	writeEvaluates(&b, entry)
	writeContext(&b, entry)
	writeControls(&b, entry)
	switch {
	case pcy != nil:
		writeTenets(&b, pcy)
	case set != nil:
		writeSetContents(&b, set)
	case grp != nil:
		writeGroupContents(&b, grp)
	}
	b.WriteString("## Usage\n\n")
	return &policyDocument{
		Body:    b.String(),
		Command: usageCommand(location, entry),
		Note:    usageNote(entry),
	}
}

// writeFacts lists the data of the material itself.
func writeFacts(
	b *strings.Builder, entry *papi.IndexEntry, set *papi.PolicySet, pcy *papi.Policy, grp *papi.PolicyGroup,
) {
	fact := func(name, value string) {
		if value != "" {
			fmt.Fprintf(b, "- **%s:** %s\n", name, value)
		}
	}

	signers := make([]string, 0, len(entry.GetSigners()))
	for _, id := range entry.GetSigners() {
		signers = append(signers, mdCode(id.Spec()))
	}
	switch {
	case !entry.GetSigned():
		fact("Signature", "not signed")
	case len(signers) == 0:
		fact("Signature", "signed")
	default:
		fact("Signature", "signed by "+strings.Join(signers, ", "))
	}

	var assertMode, enforce string
	switch {
	case pcy != nil:
		assertMode, enforce = pcy.GetMeta().GetAssertMode(), pcy.GetMeta().GetEnforce()
	case grp != nil:
		assertMode, enforce = grp.GetMeta().GetAssertMode(), grp.GetMeta().GetEnforce()
	case set != nil:
		enforce = set.GetMeta().GetEnforce()
	}
	switch strings.ToUpper(assertMode) {
	case "AND":
		fact("Passes when", "all its checks pass")
	case "OR":
		fact("Passes when", "any of its checks passes")
	}
	if strings.EqualFold(enforce, "OFF") {
		fact("Enforcement", "off: a failure is reported, not enforced")
	}
	if exp := entry.GetExpiration(); exp != nil {
		fact("Expires", exp.AsTime().Format("2006-01-02"))
	}
	if entry.GetPinsIdentities() {
		fact("Attestation signers", "pinned by the policy")
	}
	if runtimes := entry.GetRuntimes(); len(runtimes) > 0 {
		fact("Runtime", strings.Join(mdCodes(runtimes), ", "))
	}
	if transformers := entry.GetTransformers(); len(transformers) > 0 {
		fact("Transformers", strings.Join(mdCodes(transformers), ", "))
	}
	b.WriteString("\n")
}

// writeEvaluates lists the predicate types the material evaluates.
func writeEvaluates(b *strings.Builder, entry *papi.IndexEntry) {
	if len(entry.GetPredicateTypes()) == 0 && len(entry.GetChainTypes()) == 0 {
		return
	}
	b.WriteString("## Attestations\n\n")
	if types := entry.GetPredicateTypes(); len(types) > 0 {
		b.WriteString("Evaluates attestations with predicates of these types:\n\n")
		for _, t := range types {
			fmt.Fprintf(b, "- %s\n", mdCode(t))
		}
		b.WriteString("\n")
	}
	if types := entry.GetChainTypes(); len(types) > 0 {
		b.WriteString("Finds the subject to evaluate through attestations of these types:\n\n")
		for _, t := range types {
			fmt.Fprintf(b, "- %s\n", mdCode(t))
		}
		b.WriteString("\n")
	}
}

// writeContext writes the table of the context values the material takes,
// the required ones first.
func writeContext(b *strings.Builder, entry *papi.IndexEntry) {
	values := entry.GetContext()
	if len(values) == 0 {
		return
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		ri, rj := values[names[i]].GetRequired(), values[names[j]].GetRequired()
		if ri != rj {
			return ri
		}
		return names[i] < names[j]
	})

	b.WriteString("## Context values\n\n")
	b.WriteString("| Name | Type | Required | Default | Description |\n")
	b.WriteString("|------|------|----------|---------|-------------|\n")
	for _, name := range names {
		val := values[name]
		required := "no"
		if val.GetRequired() {
			required = "yes"
		}
		defaultValue := ""
		switch {
		case val.GetValue() != nil:
			// A value set by the policy cannot be changed
			defaultValue = mdCode(valueString(val.GetValue())) + " (fixed)"
		case val.GetExpression() != "":
			defaultValue = "computed"
		case val.GetDefault() != nil:
			defaultValue = mdCode(valueString(val.GetDefault()))
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n",
			mdCode(name), mdCell(val.GetType()), required, defaultValue, mdCell(val.GetDescription()),
		)
	}
	b.WriteString("\n")
}

// writeControls writes the table of the framework controls checked.
func writeControls(b *strings.Builder, entry *papi.IndexEntry) {
	controls := entry.GetControls()
	if len(controls) == 0 {
		return
	}
	names := map[string]string{}
	for _, fw := range entry.GetFrameworks() {
		names[fw.GetId()] = fw.GetName()
	}

	b.WriteString("## Controls\n\n")
	b.WriteString("| Control | Framework | Title |\n")
	b.WriteString("|---------|-----------|-------|\n")
	for _, c := range controls {
		framework := c.GetFramework()
		if name := names[framework]; name != "" {
			framework = name
		}
		fmt.Fprintf(b, "| %s | %s | %s |\n", mdCode(c.Label()), mdCell(framework), mdCell(c.GetTitle()))
	}
	b.WriteString("\n")
}

// writeTenets lists the checks of a policy: each by its title, or by the
// error it fails with when it has none, with the guidance to fix it.
// Checks that read the same are listed once.
func writeTenets(b *strings.Builder, pcy *papi.Policy) {
	var items []string
	for i, t := range pcy.GetTenets() {
		title, message := mdLine(t.GetTitle()), mdLine(t.GetError().GetMessage())
		switch {
		case title == "" && message != "":
			title, message = message, ""
		case title == "" && t.GetId() != "":
			title = mdLine(t.GetId())
		case title == "":
			title = fmt.Sprintf("Check %d", i+1)
		}

		item := "**" + title + "**"
		if message != "" {
			item += "  \n   Fails with: " + message
		}
		if guidance := mdLine(t.GetError().GetGuidance()); guidance != "" {
			item += "  \n   " + guidance
		}
		if !slices.Contains(items, item) {
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		return
	}
	b.WriteString("## Checks\n\n")
	for i, item := range items {
		fmt.Fprintf(b, "%d. %s\n", i+1, item)
	}
	b.WriteString("\n")
}

// writePolicies writes the table of the policies of a set, a group or a
// block.
func writePolicies(b *strings.Builder, policies []*papi.Policy) {
	b.WriteString("| Policy | Name |\n")
	b.WriteString("|--------|------|\n")
	for _, p := range policies {
		fmt.Fprintf(b, "| %s | %s |\n", mdCode(p.GetId()), mdCell(p.GetMeta().GetName()))
	}
	b.WriteString("\n")
}

// writeSetContents lists the policies and the groups of a set.
func writeSetContents(b *strings.Builder, set *papi.PolicySet) {
	if len(set.GetPolicies()) > 0 {
		b.WriteString("## Policies\n\n")
		writePolicies(b, set.GetPolicies())
	}
	if len(set.GetGroups()) == 0 {
		return
	}
	b.WriteString("## Policy groups\n\n")
	b.WriteString("| Group | Name | Policies |\n")
	b.WriteString("|-------|------|----------|\n")
	for _, g := range set.GetGroups() {
		var ids []string
		for _, block := range g.GetBlocks() {
			for _, p := range block.GetPolicies() {
				ids = append(ids, p.GetId())
			}
		}
		fmt.Fprintf(b, "| %s | %s | %s |\n",
			mdCode(g.GetId()), mdCell(g.GetMeta().GetName()), strings.Join(mdCodes(ids), ", "),
		)
	}
	b.WriteString("\n")
}

// writeGroupContents lists the policies of a group, by block.
func writeGroupContents(b *strings.Builder, grp *papi.PolicyGroup) {
	blocks := grp.GetBlocks()
	if len(blocks) == 0 {
		return
	}
	b.WriteString("## Policies\n\n")
	for i, block := range blocks {
		if len(blocks) > 1 {
			name := block.GetId()
			if name == "" {
				name = fmt.Sprintf("%d", i+1)
			}
			fmt.Fprintf(b, "### Block %s\n\n", mdLine(name))
			if desc := strings.TrimSpace(block.GetMeta().GetDescription()); desc != "" {
				b.WriteString(desc)
				b.WriteString("\n\n")
			}
		}
		switch strings.ToUpper(block.GetMeta().GetAssertMode()) {
		case "AND":
			b.WriteString("All of these have to pass:\n\n")
		case "OR":
			b.WriteString("One of these has to pass:\n\n")
		}
		writePolicies(b, block.GetPolicies())
	}
}

// usageCommand returns the lines of a command line that evaluates the
// material, with a placeholder for everything the user has to supply: the
// subject, the required context values and where the attestations are.
func usageCommand(location string, entry *papi.IndexEntry) []string {
	lines := []string{
		"ampel verify --subject <artifact> \\",
		"    --policy " + shellQuote(location) + " \\",
	}
	for _, name := range requiredContext(entry) {
		placeholder := "<" + name + ">"
		if t := entry.GetContext()[name].GetType(); t != "" {
			placeholder = "<" + t + ">"
		}
		lines = append(lines, "    --context "+shellQuote(name+":"+placeholder)+" \\")
	}
	return append(lines, "    --collector <collector>")
}

// usageNote explains the placeholders of the command line.
func usageNote(entry *papi.IndexEntry) string {
	note := "`<artifact>` is a file or a hash (`sha256:...`) and `<collector>` where its " +
		"attestations are, such as `jsonl:attestations.jsonl`."
	if len(entry.GetPredicateTypes()) > 0 {
		note += " The attestations have to carry the predicate types listed above."
	}
	return note + "\n"
}

// shellQuote quotes a word of a command line when a shell would not take
// it as it is.
func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"$`\\<>|&;()*?#~[]{}!") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// valueString formats a context value as it would be written on the
// command line.
func valueString(v *structpb.Value) string {
	if s, ok := v.GetKind().(*structpb.Value_StringValue); ok {
		return s.StringValue
	}
	data, err := v.MarshalJSON()
	if err != nil {
		return ""
	}
	return string(data)
}

// mdLine makes text fit in a line of markdown.
func mdLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// mdCell makes text fit in the cell of a markdown table.
func mdCell(s string) string {
	return strings.ReplaceAll(mdLine(s), "|", `\|`)
}

// mdCode writes text as inline code, in a form that also fits in the cell
// of a table. Empty text stays empty.
func mdCode(s string) string {
	s = mdLine(s)
	if s == "" {
		return ""
	}
	fence := "`"
	if strings.Contains(s, "`") {
		fence = "``"
		s = " " + s + " "
	}
	return fence + strings.ReplaceAll(s, "|", `\|`) + fence
}

func mdCodes(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, mdCode(item))
	}
	return out
}
