// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"errors"
	"fmt"
	"strings"

	"github.com/policylabs/policy"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/sirupsen/logrus"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"sigs.k8s.io/release-utils/version"
)

// runningVersion returns the version of this AMPEL, replaced in tests.
var runningVersion = func() string {
	return version.GetVersionInfo().GitVersion
}

// ErrLaterVersionRequired is the error of policy material that asks for a
// version of AMPEL later than the one running. It is what errors.Is
// matches to tell that failure from any other. The error returned is a
// VersionError, which wraps it and carries the two versions.
var ErrLaterVersionRequired = errors.New("the policy needs a later version of AMPEL")

// VersionError is returned when policy material asks for a version of
// AMPEL later than the one running: the min_ampel_version of its metadata
// or of something it contains. The material is not evaluated: a version
// that lacks what it uses would not tell what it means to check.
//
// It wraps ErrLaterVersionRequired.
type VersionError struct {
	// Required is the version the material asks for, as it is written.
	Required string

	// Running is the version of this AMPEL.
	Running string
}

func (e *VersionError) Error() string {
	return fmt.Sprintf(
		"%v: it asks for %s or later and this is %s",
		ErrLaterVersionRequired, e.Required, e.Running,
	)
}

// Unwrap makes a VersionError match ErrLaterVersionRequired.
func (e *VersionError) Unwrap() error {
	return ErrLaterVersionRequired
}

// CheckVersion tells if this AMPEL can evaluate what asks for a version of
// it: a min_ampel_version, as v1.6.0 or cut short as v1.6. It returns a
// VersionError when the version asked for is later than the one running,
// and nil when it is not or when nothing is asked for.
//
// A release is compared by its version, and so is a candidate of one:
// v1.6.0-rc.1 has what v1.6.0 is to have. A build that is not of a release
// cannot be compared, as its version is that of the last release with the
// commit it was built from and says nothing of what it has: one from
// source, or with no version at all. It is let through with a warning.
func CheckVersion(required string) error {
	return checkVersion(required, runningVersion())
}

func checkVersion(required, running string) error {
	if required == "" {
		return nil
	}
	if !semver.IsValid(required) {
		return fmt.Errorf("the policy asks for a version of AMPEL that is not one: %q", required)
	}

	// The build metadata is not part of the order: a tree with changes
	// reads as v1.6.0+dirty.
	release, _, _ := strings.Cut(running, "+")
	if !semver.IsValid(release) || module.IsPseudoVersion(release) {
		logrus.Warnf(
			"the policy needs AMPEL %s or later; this build (%s) is not a release and cannot be checked against it",
			required, running,
		)
		return nil
	}

	// A candidate of a release stands for the release.
	release = strings.TrimSuffix(release, semver.Prerelease(release))
	if semver.Compare(release, required) < 0 {
		return &VersionError{Required: required, Running: running}
	}
	return nil
}

// requiredVersion returns the version of AMPEL the policy material asks
// for: the latest among it and what it contains.
func requiredVersion(material any) string {
	switch v := material.(type) {
	case *papi.Policy:
		return v.RequiredAmpelVersion()
	case *papi.PolicySet:
		return v.RequiredAmpelVersion()
	case *papi.PolicyGroup:
		return v.RequiredAmpelVersion()
	case []*papi.PolicySet:
		required := ""
		for _, set := range v {
			required = papi.LaterVersion(required, set.RequiredAmpelVersion())
		}
		return required
	default:
		return ""
	}
}

// ExplainLoadError tells why policy material could not be read when it is
// for the version of AMPEL it asks for. Material that uses what a later
// version added does not parse in this one: when the data says it needs a
// later AMPEL, that is the error to show, and not that it could not be
// parsed. Any other error is returned as it was given.
func ExplainLoadError(err error) error {
	var needs *policy.MinVersionError
	if !errors.As(err, &needs) {
		return err
	}
	var versionErr *VersionError
	if checkErr := CheckVersion(needs.Version); errors.As(checkErr, &versionErr) {
		return versionErr
	}
	return err
}
