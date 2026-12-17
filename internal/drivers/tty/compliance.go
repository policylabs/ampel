// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/carabiner-dev/termtable"
	fwk "github.com/policylabs/compliance"
)

// complianceStatuses are the statuses of a control, in the order their
// counts are listed.
var complianceStatuses = []string{
	fwk.StatusPass, fwk.StatusSoftFail, fwk.StatusFail, fwk.StatusPartial,
	fwk.StatusNotEvaluated, fwk.StatusExcluded, fwk.StatusNotApplicable,
}

// RenderCompliance writes the report of a compliance check as a table.
func (d *Driver) RenderCompliance(w io.Writer, report *fwk.Report) error {
	if report == nil {
		return fmt.Errorf("no compliance report to render")
	}
	if _, err := d.complianceTable(report).WriteTo(w); err != nil {
		return fmt.Errorf("rendering compliance table: %w", err)
	}
	return nil
}

// complianceTable builds the view of a compliance check: a banner, the
// framework, the subject and the outcome, and then a row for each control
// the check asked for, followed by one for each of its items.
func (d *Driver) complianceTable(report *fwk.Report) *termtable.Table {
	t := termtable.NewTable()

	d.banner(t, "Compliance Check", 3)

	// Identifiers stay on one line, with room for an item under
	// its control.
	t.Column(0).Style("white-space: nowrap; min-width: 18; max-width: 24")
	// The status slot fits the dot and the widest label, NOT_EVALUATED.
	t.Column(1).Style("white-space: nowrap; min-width: 15; max-width: 15")

	status := fmt.Sprintf("%s %s", d.Decorator.StatusToDot(report.Status), d.Decorator.Bold(report.Status))
	if report.Status == fwk.StatusPass && !report.Complete {
		status += " " + w2("(not every control was evaluated)")
	}
	addComplianceRow(t, "Framework", complianceFramework(report))
	addComplianceRow(t, "Status", status)
	if report.Subject != nil {
		addComplianceRow(t, "Subject", complianceSubject(report.Subject))
	}
	addComplianceRow(t, "Controls", complianceCounts(report))

	head := t.AddRow()
	head.AddCell(termtable.WithContent(d.Decorator.Bold("Control")))
	head.AddCell(termtable.WithContent(d.Decorator.Bold("Status")))
	head.AddCell(termtable.WithContent(d.Decorator.Bold("Details")))

	reasons := map[string]string{}
	for _, e := range report.Parameters.GetExcluded() {
		reasons[e.GetId()] = e.GetReason()
	}

	for _, control := range report.Controls {
		// What the check did not ask for is not part of it
		if control.Status == fwk.StatusNotApplicable {
			continue
		}
		details := strings.TrimSpace(control.Control.Title)
		if sources := assessmentPolicies(control.Assessments); sources != "" {
			details = strings.TrimSpace(details + "\n" + w2(sources))
		}
		if _, ok := reasons[control.Control.ID]; ok && control.Status == fwk.StatusExcluded {
			details = strings.TrimSpace(details + "\n" + w2(leftOut(reasons[control.Control.ID])))
		}
		row := t.AddRow()
		row.AddCell(termtable.WithContent(d.Decorator.Bold(control.Control.ID)))
		row.AddCell(termtable.WithContent(
			fmt.Sprintf("%s %s", d.Decorator.StatusToDot(control.Status), d.Decorator.Bold(control.Status))))
		row.AddCell(termtable.WithContent(details))

		for _, req := range control.Items {
			if req.Status == fwk.StatusNotApplicable {
				continue
			}
			row := t.AddRow()
			row.AddCell(termtable.WithContent("  " + req.Item.ID))
			row.AddCell(termtable.WithContent(
				fmt.Sprintf("%s %s", d.Decorator.StatusToDot(req.Status), req.Status)))
			row.AddCell(termtable.WithContent(w2(itemDetails(req, reasons[req.Item.ID]))))
		}
	}
	return t
}

// addComplianceRow adds a row of the heading of the table: a label, and
// its value across the other two columns.
func addComplianceRow(t *termtable.Table, label, value string) {
	row := t.AddRow()
	row.AddCell(termtable.WithContent(label))
	row.AddCell(
		termtable.WithContent(value),
		termtable.WithColSpan(2),
		termtable.WithCellStyle("white-space: normal"),
	)
}

// leftOut says that something was excluded from the check and why, when a
// reason was given.
func leftOut(reason string) string {
	if reason == "" {
		return "left out of the check"
	}
	return "left out of the check: " + reason
}

// itemDetails tells where the status of an item comes from. The reason is
// the one given to exclude it.
func itemDetails(req *fwk.ItemReport, reason string) string {
	switch {
	case req.Status == fwk.StatusExcluded:
		return leftOut(reason)
	case req.Inherited:
		return "as the control"
	case len(req.Assessments) == 0:
		return "no results"
	default:
		return assessmentPolicies(req.Assessments)
	}
}

// assessmentPolicies lists what was evaluated to produce a list of
// assessments: the ids of the policies, with the status each ended in when
// they do not agree.
func assessmentPolicies(assessments []*fwk.Assessment) string {
	mixed := false
	for _, e := range assessments {
		if e.GetStatus() != assessments[0].GetStatus() {
			mixed = true
			break
		}
	}
	sources := make([]string, 0, len(assessments))
	for _, e := range assessments {
		source := e.GetPolicy().GetName()
		if source == "" {
			source = "(unnamed)"
		}
		if mixed {
			source += " " + e.GetStatus()
		}
		if !slices.Contains(sources, source) {
			sources = append(sources, source)
		}
	}
	return strings.Join(sources, ", ")
}

// complianceFramework names the framework of a report, with its version
// and the profile checked.
func complianceFramework(report *fwk.Report) string {
	name := ""
	if report.Framework != nil {
		name = strings.TrimSpace(report.Framework.Title)
		if name == "" {
			name = report.Framework.ID
		}
		if v := report.Framework.Version; v != "" {
			name += " " + v
		}
	}
	if report.Profile != "" {
		name += " (" + report.Profile + ")"
	}
	return strings.TrimSpace(name)
}

// complianceSubject formats the subject of a check: its name or URI, and
// its digests.
func complianceSubject(s *fwk.Subject) string {
	lines := []string{}
	switch {
	case s.Name != "":
		lines = append(lines, s.Name)
	case s.URI != "":
		lines = append(lines, s.URI)
	}
	algos := make([]string, 0, len(s.Digest))
	for algo := range s.Digest {
		algos = append(algos, algo)
	}
	slices.Sort(algos)
	for _, algo := range algos {
		lines = append(lines, algo+":"+s.Digest[algo])
	}
	return strings.Join(lines, "\n")
}

// complianceCounts counts the controls of a report by status. Controls
// the check did not ask for, or that were left out of it, are not counted
// as checked.
func complianceCounts(report *fwk.Report) string {
	counts := map[string]int{}
	checked := 0
	for _, control := range report.Controls {
		counts[control.Status]++
		if control.Status != fwk.StatusNotApplicable && control.Status != fwk.StatusExcluded {
			checked++
		}
	}
	parts := []string{}
	for _, s := range complianceStatuses {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	ret := fmt.Sprintf("%d checked", checked)
	if len(parts) > 0 {
		ret += ": " + strings.Join(parts, ", ")
	}
	return ret
}
