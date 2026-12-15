// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/carabiner-dev/termtable"
	intoto "github.com/in-toto/attestation/go/v1"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/index"
	"github.com/stretchr/testify/require"
)

const (
	findTypeOSV   = "https://ossf.github.io/osv-schema/results"
	findTypeSLSA  = "https://slsa.dev/provenance/v1"
	findRepo      = "git+https://github.com/example/policies"
	findCommit    = "0123456789abcdef0123456789abcdef01234567"
	findPathOSV   = "osv/no-vulns.json"
	findPathSLSA  = "slsa/builder-id.json"
	findPathGroup = "groups/osps/vm-05.json"
	findIDSLSA    = "slsa-builder-id"
	findIDGroup   = "OSPS-VM-05"
	findFwOSPS    = "OSPS"
	findFwSLSA    = "SLSA"
)

var findSubjectDigest = strings.Repeat("cd", 32)

func findLocator(path string) string {
	return findRepo + "@" + findCommit + "#" + path
}

// findTestIndex writes an index to a file and returns its path.
func findTestIndex(t *testing.T) string {
	t.Helper()
	required, optional := true, false
	location := func(path string) *intoto.ResourceDescriptor {
		return &intoto.ResourceDescriptor{Uri: findLocator(path)}
	}
	idx := &papi.Index{
		Source: index.Source(findRepo, findCommit),
		Entries: []*papi.IndexEntry{
			{
				Path:           findPathGroup,
				Kind:           papi.MaterialKind_MATERIAL_KIND_POLICY_GROUP,
				Id:             findIDGroup,
				Name:           "No Exploitable Vulnerabilities",
				Location:       location(findPathGroup),
				PredicateTypes: []string{findTypeOSV + "@v1"},
				Controls:       []*papi.Control{{Framework: findFwOSPS, Class: "VM", Id: "05"}},
				Frameworks:     []*papi.FrameworkRef{{Id: findFwOSPS}},
			},
			{
				Path:           findPathOSV,
				Kind:           papi.MaterialKind_MATERIAL_KIND_POLICY,
				Id:             "no-vulns",
				Name:           "No vulnerabilities",
				Description:    "Fails when the OSV scan reports findings.",
				Location:       location(findPathOSV),
				PredicateTypes: []string{findTypeOSV + "@v1"},
			},
			{
				Path:           findPathSLSA,
				Kind:           papi.MaterialKind_MATERIAL_KIND_POLICY,
				Id:             findIDSLSA,
				Name:           "Expected Builder",
				Location:       location(findPathSLSA),
				PredicateTypes: []string{findTypeSLSA},
				Controls:       []*papi.Control{{Framework: findFwSLSA, Class: "BUILD", Id: "LEVEL_1"}},
				Frameworks:     []*papi.FrameworkRef{{Id: findFwSLSA}},
				Context: map[string]*papi.ContextVal{
					"builderId": {Type: "string", Required: &required},
					"buildType": {Type: "string", Required: &required},
					"strict":    {Type: "bool", Required: &optional},
					"verbose":   {Type: "bool"},
				},
			},
		},
	}
	data, err := index.MarshalJSON(idx)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "index.json")
	require.NoError(t, os.WriteFile(file, data, 0o600))
	return file
}

// findStatement returns an unsigned statement with a predicate of a type
// about the test subject.
func findStatement(predicateType string) []byte {
	return []byte(`{"_type":"https://in-toto.io/Statement/v1",` +
		`"subject":[{"name":"artifact","digest":{"sha256":"` + findSubjectDigest + `"}}],` +
		`"predicateType":"` + predicateType + `","predicate":{"results":[]}}`)
}

// findAttestationFile writes a statement to a file and returns its path.
func findAttestationFile(t *testing.T, predicateType string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "attestation.intoto.json")
	require.NoError(t, os.WriteFile(path, findStatement(predicateType), 0o600))
	return path
}

// findCollector writes statements to a jsonl file and returns the init
// string of a collector that reads it.
func findCollector(t *testing.T, predicateTypes ...string) string {
	t.Helper()
	// Not t.TempDir: the jsonl collector leaves its file open, and on
	// Windows a directory with an open file cannot be removed, which
	// fails the test at cleanup.
	dir, err := os.MkdirTemp("", "policy-find-collector-") //nolint:usetesting // see above
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) //nolint:errcheck // best effort
	lines := make([]string, 0, len(predicateTypes))
	for _, predicateType := range predicateTypes {
		lines = append(lines, string(findStatement(predicateType)))
	}
	path := filepath.Join(dir, "attestations.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600))
	return "jsonl:" + path
}

// runFind runs the command with the options and returns what it wrote.
func runFind(t *testing.T, opts *policyFindOptions, words ...string) (stdout, stderr string, err error) {
	t.Helper()
	if opts.Format == "" {
		opts.Format = formatTTY
	}
	require.NoError(t, opts.Validate())
	var out, errOut bytes.Buffer
	err = opts.Run(t.Context(), words, &out, &errOut)
	return out.String(), errOut.String(), err
}

// findPaths runs the command and returns the paths of what it found.
func findPaths(t *testing.T, opts *policyFindOptions, words ...string) []string {
	t.Helper()
	opts.Format = formatJSON
	stdout, _, err := runFind(t, opts, words...)
	require.NoError(t, err)

	var entries []struct {
		Path string `json:"path"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &entries))
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	return paths
}

func TestPolicyFind(t *testing.T) {
	t.Parallel()
	indexFile := findTestIndex(t)
	osvAttestation := findAttestationFile(t, findTypeOSV+"@v1.6.7")
	collector := findCollector(t, findTypeSLSA, findTypeSLSA, "https://example.com/other/v1")
	subject := "sha256:" + findSubjectDigest

	for _, tc := range []struct {
		name   string
		opts   policyFindOptions
		words  []string
		expect []string
	}{
		{"everything", policyFindOptions{}, nil, []string{findPathGroup, findPathOSV, findPathSLSA}},
		{"words", policyFindOptions{}, []string{"osv", "findings"}, []string{findPathOSV}},
		// The attestation carries a more precise version than the policies ask for
		{"attestation", policyFindOptions{AttestationFiles: []string{osvAttestation}}, nil, []string{findPathGroup, findPathOSV}},
		{"attestation-exact", policyFindOptions{AttestationFiles: []string{osvAttestation}, ExactTypes: true}, nil, []string{}},
		{"attestation-and-kind", policyFindOptions{AttestationFiles: []string{osvAttestation}, Kinds: []string{index.KindPolicy}}, nil, []string{findPathOSV}},
		{"subject", policyFindOptions{Subject: subject, Collectors: []string{collector}}, nil, []string{findPathSLSA}},
		{"subject-and-attestation", policyFindOptions{
			Subject: subject, Collectors: []string{collector}, AttestationFiles: []string{osvAttestation},
		}, nil, []string{findPathGroup, findPathOSV, findPathSLSA}},
		{"type", policyFindOptions{PredicateTypes: []string{findTypeSLSA}}, nil, []string{findPathSLSA}},
		{"type-versioned", policyFindOptions{PredicateTypes: []string{findTypeOSV + "@v1.2"}}, nil, []string{findPathGroup, findPathOSV}},
		{"kind", policyFindOptions{Kinds: []string{index.KindGroup}}, nil, []string{findPathGroup}},
		{"id", policyFindOptions{IDs: []string{findIDSLSA}}, nil, []string{findPathSLSA}},
		{"ids", policyFindOptions{IDs: []string{findIDSLSA, findIDGroup}}, nil, []string{findPathGroup, findPathSLSA}},
		// An ID is matched whole
		{"id-partial", policyFindOptions{IDs: []string{"slsa-builder"}}, nil, []string{}},
		{"framework", policyFindOptions{Frameworks: []string{"slsa"}}, nil, []string{findPathSLSA}},
		{"control", policyFindOptions{Controls: []string{findIDGroup}}, nil, []string{findPathGroup}},
		{"control-class", policyFindOptions{Controls: []string{"osps-vm"}}, nil, []string{findPathGroup}},
		{"control-partial", policyFindOptions{Controls: []string{"OSPS-V"}}, nil, []string{}},
		{"signed", policyFindOptions{Signed: true}, nil, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			opts.Index = indexFile
			require.Equal(t, tc.expect, findPaths(t, &opts, tc.words...))
		})
	}
}

// What is not a result goes to stderr: the predicate types read from the
// attestations, each once, and what the index is.
func TestPolicyFindStatus(t *testing.T) {
	t.Parallel()
	opts := &policyFindOptions{
		Index:            findTestIndex(t),
		Subject:          "sha256:" + findSubjectDigest,
		Collectors:       []string{findCollector(t, findTypeSLSA, findTypeSLSA)},
		AttestationFiles: []string{findAttestationFile(t, findTypeOSV+"@v1.6.7")},
		Format:           formatURI,
	}
	stdout, stderr, err := runFind(t, opts)
	require.NoError(t, err)
	require.Equal(t,
		"predicate types in the attestations: "+findTypeOSV+"@v1.6.7, "+findTypeSLSA+"\n"+
			"index of 3 policy materials from https://github.com/example/policies at 0123456789ab, not signed\n",
		stderr,
	)
	require.Equal(t,
		findLocator(findPathGroup)+"\n"+findLocator(findPathOSV)+"\n"+findLocator(findPathSLSA)+"\n",
		stdout,
	)
}

// Asked about attestations that are not there, the command does not list
// every policy.
func TestPolicyFindNoAttestations(t *testing.T) {
	t.Parallel()
	indexFile := findTestIndex(t)

	t.Run("subject-without-attestations", func(t *testing.T) {
		t.Parallel()
		_, _, err := runFind(t, &policyFindOptions{
			Index:      indexFile,
			Subject:    "sha256:" + strings.Repeat("00", 32),
			Collectors: []string{findCollector(t, findTypeSLSA)},
		})
		require.ErrorContains(t, err, "no attestations found")
	})

	t.Run("missing-file", func(t *testing.T) {
		t.Parallel()
		_, _, err := runFind(t, &policyFindOptions{
			Index:            indexFile,
			AttestationFiles: []string{filepath.Join(t.TempDir(), "missing.json")},
		})
		require.Error(t, err)
	})

	t.Run("bad-subject", func(t *testing.T) {
		t.Parallel()
		_, _, err := runFind(t, &policyFindOptions{
			Index:      indexFile,
			Subject:    "not-a-digest-nor-a-file",
			Collectors: []string{findCollector(t, findTypeSLSA)},
		})
		require.ErrorContains(t, err, "unable to identify subject")
	})
}

func TestPolicyFindTable(t *testing.T) {
	t.Parallel()
	indexFile := findTestIndex(t)

	t.Run("lists-required-context", func(t *testing.T) {
		t.Parallel()
		stdout, _, err := runFind(t, &policyFindOptions{Index: indexFile, Kinds: []string{index.KindPolicy}}, "builder")
		require.NoError(t, err)
		lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
		require.Len(t, lines, 3)
		require.Equal(t, []string{"KIND", "ID", "NAME", "REQUIRES", "PATH"}, strings.Fields(lines[0]))
		require.Empty(t, strings.Trim(lines[1], " ─"), "a rule under the header")
		// Only the context values that are required, sorted
		require.Equal(t,
			[]string{"policy", findIDSLSA, "Expected", "Builder", "buildType,", "builderId", findPathSLSA},
			strings.Fields(lines[2]),
		)
	})

	t.Run("nothing-found", func(t *testing.T) {
		t.Parallel()
		stdout, _, err := runFind(t, &policyFindOptions{Index: indexFile}, "nothing-has-this")
		require.NoError(t, err)
		require.Equal(t, "No policy materials found.\n", stdout)
	})

	t.Run("fits-width", func(t *testing.T) {
		t.Parallel()
		entries := []*papi.IndexEntry{{
			Kind: papi.MaterialKind_MATERIAL_KIND_POLICY_GROUP,
			Id:   "OSPS-VM-01",
			Name: "Coordinated Vulnerability Disclosure Policy",
			Path: "groups/osps-baseline/osps-vm-01.json",
		}}
		var out bytes.Buffer
		require.NoError(t, writePolicyEntriesTable(&out, entries, 60))
		table := out.String()
		for _, line := range strings.Split(strings.TrimRight(table, "\n"), "\n") {
			require.LessOrEqual(t, termtable.DisplayWidth(line), 60, line)
		}
		// The kind and the ID are whole, the name is shortened
		require.Contains(t, table, " group ")
		require.Contains(t, table, " OSPS-VM-01 ")
		require.Contains(t, table, "…")
	})
}

func TestPolicyFindOptionsValidate(t *testing.T) {
	t.Parallel()
	valid := func() *policyFindOptions {
		return &policyFindOptions{Index: index.CommunityReference, Format: formatTTY}
	}
	require.NoError(t, valid().Validate())

	for name, change := range map[string]func(*policyFindOptions){
		"no-index":             func(o *policyFindOptions) { o.Index = "" },
		"bad-format":           func(o *policyFindOptions) { o.Format = "yaml" },
		"bad-kind":             func(o *policyFindOptions) { o.Kinds = []string{"policies"} },
		"collector-no-subject": func(o *policyFindOptions) { o.Collectors = []string{"jsonl:a.jsonl"} },
		"subject-no-collector": func(o *policyFindOptions) { o.Subject = "sha256:" + findSubjectDigest },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := valid()
			change(opts)
			require.Error(t, opts.Validate())
		})
	}

	withSubject := valid()
	withSubject.Subject = "sha256:" + findSubjectDigest
	withSubject.Collectors = []string{"jsonl:a.jsonl"}
	require.NoError(t, withSubject.Validate())
}

// An index that is not signed is refused when signers are named.
func TestPolicyFindIndexSigner(t *testing.T) {
	t.Parallel()
	_, _, err := runFind(t, &policyFindOptions{
		Index:        findTestIndex(t),
		IndexSigners: []string{"sigstore::https://issuer.example::releaser@example.com"},
	})
	require.ErrorIs(t, err, index.ErrNotSigned)
}

// The help lists the flags under the headings of the command.
func TestPolicyFindHelp(t *testing.T) {
	t.Parallel()
	help := helpOf(t, newPolicyFindCommand(), "--help")
	for _, want := range []string{
		"Attestations to Find Policies For:", "Search Criteria:", "Policy Index:", "Output:",
		"--attestation ", "--collector ", "--subject ", "--control ", "--index-signer ",
		index.CommunityReference,
	} {
		require.Contains(t, help, want)
	}
	require.NotContains(t, help, "Other Flags:")
}
