// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"

	fwk "github.com/policylabs/compliance"
	papi "github.com/policylabs/policy/api/v1"

	"github.com/policylabs/ampel/internal/drivers/attester"
	"github.com/policylabs/ampel/internal/drivers/html"
	"github.com/policylabs/ampel/internal/drivers/markdown"
	"github.com/policylabs/ampel/internal/drivers/summary"
	"github.com/policylabs/ampel/internal/drivers/svr"
	"github.com/policylabs/ampel/internal/drivers/tty"
	"github.com/policylabs/ampel/internal/drivers/vsa"
)

type driversList map[string]Driver

var (
	drivers = driversList{}
	drMtx   sync.Mutex
)

func LoadDefaultDrivers() {
	drMtx.Lock()
	drivers["attestation"] = attester.New()
	drivers["html"] = html.New()
	drivers["markdown"] = markdown.New()
	drivers["summary"] = summary.New()
	drivers["tty"] = tty.New()
	drivers["svr"] = svr.New()
	drivers["vsa"] = vsa.New()
	drMtx.Unlock()
}

// Formats returns the names of the registered rendering drivers
func Formats() []string {
	LoadDefaultDrivers()
	drMtx.Lock()
	defer drMtx.Unlock()
	return slices.Sorted(maps.Keys(drivers))
}

func GetDriverBytType(t string) Driver {
	drMtx.Lock()
	defer drMtx.Unlock()
	if d, ok := drivers[t]; ok {
		return d
	}
	return nil
}

func RegisterDriver(t string, driver Driver) {
	drMtx.Lock()
	drivers[t] = driver
	drMtx.Unlock()
}

func UnregisterDriver(t string, driver Driver) {
	drMtx.Lock()
	delete(drivers, t)
	drMtx.Unlock()
}

func NewEngine() *Engine {
	LoadDefaultDrivers()
	return &Engine{
		Driver: tty.New(),
	}
}

// Driver renders evaluation results in one output format. Beyond rendering,
// a driver says which evaluation statuses it can render: a VSA has no way
// to say SKIP, a terminal table renders anything. A caller that may answer
// a status asks before evaluating, so a run never ends in results that
// cannot be rendered.
type Driver interface {
	RenderResultSet(w io.Writer, status *papi.ResultSet) error
	RenderResult(w io.Writer, status *papi.Result) error
	RenderResultGroup(w io.Writer, status *papi.ResultGroup) error
	// SupportsStatus reports whether results with the status can be
	// rendered.
	SupportsStatus(status string) bool
}

// ComplianceDriver renders the report of a compliance check in one output
// format. It is its own interface as not every format of the evaluation
// results has a rendering of a check.
type ComplianceDriver interface {
	RenderCompliance(w io.Writer, report *fwk.Report) error
}

// ComplianceFormats returns the names of the registered drivers that
// render compliance checks.
func ComplianceFormats() []string {
	LoadDefaultDrivers()
	drMtx.Lock()
	defer drMtx.Unlock()
	formats := []string{}
	for name, d := range drivers {
		if _, ok := d.(ComplianceDriver); ok {
			formats = append(formats, name)
		}
	}
	slices.Sort(formats)
	return formats
}

// GetComplianceDriver returns the driver that renders compliance checks
// in a format.
func GetComplianceDriver(format string) (ComplianceDriver, error) {
	LoadDefaultDrivers()
	d := GetDriverBytType(format)
	if d == nil {
		return nil, fmt.Errorf("no rendering driver for format %q", format)
	}
	cd, ok := d.(ComplianceDriver)
	if !ok {
		return nil, fmt.Errorf("format %q does not render compliance checks", format)
	}
	return cd, nil
}

type Engine struct {
	Driver Driver
}

// SetDriver sets the ourput driver format
func (e *Engine) SetDriver(format string) error {
	d := GetDriverBytType(format)
	if d == nil {
		return fmt.Errorf("no rendering driver for format %q", format)
	}
	e.Driver = d
	return nil
}

// SupportsStatus calls the method of the same name of the configured driver
func (e *Engine) SupportsStatus(status string) bool {
	return e.Driver.SupportsStatus(status)
}

// RenderResultSet calls the method of the same name of the configured driver
func (e *Engine) RenderResultSet(w io.Writer, rset *papi.ResultSet) error {
	return e.Driver.RenderResultSet(w, rset)
}

// RenderResult calls the method of the same name of the configured driver
func (e *Engine) RenderResult(w io.Writer, result *papi.Result) error {
	return e.Driver.RenderResult(w, result)
}
