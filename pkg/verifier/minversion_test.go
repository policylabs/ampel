// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"context"
	"errors"
	"fmt"
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/policy"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/stretchr/testify/require"
)

func TestCheckVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		required string
		running  string
		// refused tells if the material is not to be evaluated.
		refused bool
	}{
		{"nothing-asked", "", "v1.5.0", false},
		{"same-version", "v1.6.0", "v1.6.0", false},
		{"later-release", "v1.6.0", "v1.7.2", false},
		{"older-release", "v1.6.0", "v1.5.0", true},
		{"older-patch", "v1.6.1", "v1.6.0", true},
		{"minor-ten-is-after-nine", "v1.9.0", "v1.10.0", false},

		// A version cut short is its first release
		{"short-met", "v1.6", "v1.6.0", false},
		{"short-met-by-a-patch", "v1.6", "v1.6.3", false},
		{"short-not-met", "v1.6", "v1.5.9", true},
		{"major-alone", "v2", "v1.9.0", true},

		// A candidate has what its release is to have
		{"candidate-of-the-release", "v1.6.0", "v1.6.0-rc.1", false},
		{"candidate-of-an-older-release", "v1.6.0", "v1.5.0-rc.1", true},

		// A tree with changes is the release it was built from
		{"dirty-release", "v1.6.0", "v1.6.0+dirty", false},
		{"dirty-older-release", "v1.6.0", "v1.5.0+dirty", true},

		// What is not a release cannot be compared and is let through
		{"built-from-source", "v1.6.0", "v1.5.1-0.20261218220837-73a3e2842d57", false},
		{"built-from-source-with-changes", "v1.6.0", "v1.5.1-0.20261218220837-73a3e2842d57+dirty", false},
		{"no-version", "v1.6.0", "devel", false},
		{"unknown", "v1.6.0", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkVersion(tc.required, tc.running)
			if !tc.refused {
				require.NoError(t, err)
				return
			}
			var versionErr *VersionError
			require.ErrorAs(t, err, &versionErr)
			require.Equal(t, tc.required, versionErr.Required)
			require.Equal(t, tc.running, versionErr.Running)
			require.ErrorIs(t, err, ErrLaterVersionRequired)
			require.EqualError(
				t, err,
				"the policy needs a later version of AMPEL: it asks for "+tc.required+" or later and this is "+tc.running,
			)
		})
	}

	// A version that is not one is an error of the policy, whatever runs it.
	require.ErrorContains(t, checkVersion("soon", "v1.6.0"), "not one")
}

// What a set or a group asks for is what anything in it does.
func TestRequiredVersion(t *testing.T) {
	t.Parallel()
	needs := func(v string) *papi.Policy { return &papi.Policy{Meta: &papi.Meta{MinAmpelVersion: v}} }
	set := &papi.PolicySet{
		Policies: []*papi.Policy{needs("v1.6")},
		Groups: []*papi.PolicyGroup{
			{Blocks: []*papi.PolicyBlock{{Policies: []*papi.Policy{needs("v1.8.0")}}}},
		},
	}
	require.Equal(t, "v1.6", requiredVersion(needs("v1.6")))
	require.Equal(t, "v1.8.0", requiredVersion(set))
	require.Equal(t, "v1.8.0", requiredVersion(set.Groups[0]))
	require.Equal(t, "v1.8.0", requiredVersion([]*papi.PolicySet{{}, set}))
	require.Empty(t, requiredVersion(&papi.Policy{}))
	require.Empty(t, requiredVersion("not policy material"))
}

// The verifier refuses to evaluate what asks for a later AMPEL, before it
// looks at anything else.
//
//nolint:paralleltest // replaces the version of the running AMPEL
func TestVerifyRefusesALaterVersion(t *testing.T) {
	prev := runningVersion
	t.Cleanup(func() { runningVersion = prev })
	runningVersion = func() string { return "v1.6.0" }

	subject := &gointoto.ResourceDescriptor{Digest: map[string]string{"sha256": "abc"}}
	ampel := &Ampel{}

	_, err := ampel.Verify(
		context.Background(), &VerificationOptions{},
		&papi.Policy{Id: "future", Meta: &papi.Meta{MinAmpelVersion: "v1.7"}}, subject,
	)
	var versionErr *VersionError
	// What a caller of the library matches, with the versions for those
	// who want them
	require.ErrorIs(t, err, ErrLaterVersionRequired)
	require.ErrorAs(t, err, &versionErr)
	require.Equal(t, "v1.7", versionErr.Required)
	require.Equal(t, "v1.6.0", versionErr.Running)

	// And one of a set, for something in it
	_, err = ampel.Verify(
		context.Background(), &VerificationOptions{},
		&papi.PolicySet{Policies: []*papi.Policy{{Id: "future", Meta: &papi.Meta{MinAmpelVersion: "v2"}}}}, subject,
	)
	require.ErrorAs(t, err, &versionErr)
	require.Equal(t, "v2", versionErr.Required)
}

// Material that does not parse and asks for a later AMPEL is told as
// needing it. Asking for this version or an earlier one explains nothing:
// the error of parsing stands.
//
//nolint:paralleltest // replaces the version of the running AMPEL
func TestExplainLoadError(t *testing.T) {
	prev := runningVersion
	t.Cleanup(func() { runningVersion = prev })
	runningVersion = func() string { return "v1.6.0" }

	parse := errors.New("unable to parse a policy, group or policySet from data")
	later := fmt.Errorf("compiling: %w", &policy.MinVersionError{Version: "v1.7", Err: parse})
	var versionErr *VersionError
	require.ErrorIs(t, ExplainLoadError(later), ErrLaterVersionRequired)
	require.ErrorAs(t, ExplainLoadError(later), &versionErr)
	require.Equal(t, "v1.7", versionErr.Required)

	met := fmt.Errorf("compiling: %w", &policy.MinVersionError{Version: "v1.6", Err: parse})
	require.Equal(t, met, ExplainLoadError(met))
	require.NotErrorIs(t, ExplainLoadError(met), ErrLaterVersionRequired)

	require.Equal(t, parse, ExplainLoadError(parse))
	require.NoError(t, ExplainLoadError(nil))
}
