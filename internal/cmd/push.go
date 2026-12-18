// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/envelope"
)

// pushFlagHelp is the help of the --push flag, the same in every command
// that attests.
const pushFlagHelp = "repositories to push the attestation to, as collectors are named (e.g. github:org/repo): those that can store attestations"

// pusher pushes the attestations a command writes to attestation
// repositories: the ones collectors read from that can also store.
type pusher struct {
	locations []string
	storers   []attestation.Storer
}

// newPusher builds the repositories the locations name, written as the
// --collector flag takes them. It is built before the command does its
// work, so that a location that is unknown, or names a repository that
// cannot store attestations, is refused before anything is evaluated.
func newPusher(locations []string) (*pusher, error) {
	if err := loadRepositoryTypes(); err != nil {
		return nil, fmt.Errorf("loading repository collector types: %w", err)
	}
	p := &pusher{}
	errs := []error{}
	for _, location := range locations {
		repo, err := collector.RepositoryFromString(location)
		if err != nil {
			errs = append(errs, fmt.Errorf("push location %q: %w", location, err))
			continue
		}
		storer, ok := repo.(attestation.Storer)
		if !ok {
			errs = append(errs, fmt.Errorf("push location %q: the repository cannot store attestations", location))
			continue
		}
		p.locations = append(p.locations, location)
		p.storers = append(p.storers, storer)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return p, nil
}

// Push stores an attestation, as it was written, in every repository.
// One that fails does not keep the attestation from the others: the
// error tells which of them failed.
func (p *pusher) Push(ctx context.Context, data []byte) error {
	if p == nil || len(p.storers) == 0 {
		return nil
	}
	envelopes, err := envelope.Parsers.Parse(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("parsing the attestation to push: %w", err)
	}
	errs := []error{}
	for i, storer := range p.storers {
		if err := storer.Store(ctx, attestation.StoreOptions{}, envelopes); err != nil {
			errs = append(errs, fmt.Errorf("pushing the attestation to %q: %w", p.locations[i], err))
		}
	}
	return errors.Join(errs...)
}
