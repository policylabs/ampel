// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"

	"github.com/policylabs/collector"
	"github.com/policylabs/policy/repository/results"
)

// loadRepositoryTypes makes known to the collector the repository types a
// --collector flag can name: the ones the collector ships with and the
// repository of the evidence carried in results, which lives with the
// results in the policy module (the collector is a dependency of it).
//
// The results type serves the attestations a previous evaluation recorded
// with its results, so the same verification can be run again from them:
//
//	ampel verify --collector results:previous.intoto.json ...
func loadRepositoryTypes() error {
	if err := collector.LoadDefaultRepositoryTypes(); err != nil {
		return err
	}
	if err := collector.RegisterCollectorType(results.TypeMoniker, results.Build); err != nil &&
		!errors.Is(err, collector.ErrTypeAlreadyRegistered) {
		return err
	}
	return nil
}
