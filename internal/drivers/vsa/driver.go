// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package vsa

import (
	"io"

	fwk "github.com/policylabs/compliance"
	papi "github.com/policylabs/policy/api/v1"

	"github.com/policylabs/ampel/pkg/attest"
)

func New() *Driver {
	return &Driver{
		Attester: attest.New(),
	}
}

type Driver struct {
	Attester *attest.ResultsAttester
}

func (d *Driver) RenderResultSet(w io.Writer, set *papi.ResultSet) error {
	return d.Attester.AttestTo(w, set, attest.WithFormat("vsa"))
}

func (d *Driver) RenderResult(w io.Writer, result *papi.Result) error {
	return d.Attester.AttestTo(w, result, attest.WithFormat("vsa"))
}

func (d *Driver) RenderResultGroup(w io.Writer, group *papi.ResultGroup) error {
	return d.Attester.AttestTo(w, group, attest.WithFormat("vsa"))
}

// SupportsStatus reports whether the attestation format can record the
// status.
func (d *Driver) SupportsStatus(status string) bool {
	return d.Attester.SupportsStatus("vsa", status)
}

// RenderCompliance writes the attestation of a compliance check.
func (d *Driver) RenderCompliance(w io.Writer, report *fwk.Report) error {
	return d.Attester.AttestCheckTo(w, report, attest.WithFormat("vsa"))
}
