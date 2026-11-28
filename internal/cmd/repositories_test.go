// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/policy/repository/results"
	"github.com/stretchr/testify/require"
)

func TestLoadRepositoryTypes(t *testing.T) {
	t.Parallel()
	require.NoError(t, loadRepositoryTypes())
	// Loading them again is not an error
	require.NoError(t, loadRepositoryTypes())

	// A type the collector ships with
	path := filepath.Join(t.TempDir(), "attestations.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("{}\n"), 0o600))
	_, err := collector.RepositoryFromString("jsonl:" + path)
	require.NoError(t, err)

	// The repository of the evidence carried in results
	repo, err := collector.RepositoryFromString(results.TypeMoniker + ":results.intoto.json")
	require.NoError(t, err)
	require.IsType(t, &results.Collector{}, repo)
	_, ok := repo.(attestation.Fetcher)
	require.True(t, ok)
}
