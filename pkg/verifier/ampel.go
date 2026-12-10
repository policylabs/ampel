// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"errors"
	"fmt"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"

	"github.com/policylabs/ampel/pkg/publisher"
	publisherdrivers "github.com/policylabs/ampel/pkg/publisher/drivers"
)

// ErrMissingAttestations is the error of a tenet that was not evaluated
// because none of the attestations it reads were found. Its message is the
// one the policy module names, which is what readers of the results match.
var ErrMissingAttestations = errors.New(papi.MessageMissingAttestations)

// ErrUnverifiedAttestations is returned (wrapped) when evidence was supplied
// but none of it could be admitted because no signature verified: the
// attestations are unsigned, or signed with keys the verifier does not hold.
var ErrUnverifiedAttestations = errors.New("no verified attestations available to evaluate the policy")

func New(opts ...fnOpt) (*Ampel, error) {
	agent, err := collector.New()
	if err != nil {
		return nil, err
	}
	ampel := &Ampel{
		impl:      &defaultIplementation{},
		Collector: agent,
		publisher: publisher.New(),
	}

	for _, opFn := range opts {
		if err := opFn(ampel); err != nil {
			return nil, err
		}
	}

	// Register the built-in emitter types (unless disabled) before the publisher
	// builds its queued emitters, which look them up by moniker.
	if ampel.publisher.LoadsDefaults() {
		if err := publisherdrivers.LoadDefaultEmitterTypes(); err != nil {
			return nil, fmt.Errorf("loading default emitter types: %w", err)
		}
	}
	if err := ampel.publisher.Build(); err != nil {
		return nil, fmt.Errorf("building publisher: %w", err)
	}

	return ampel, nil
}

type fnOpt func(*Ampel) error

var WithCollector = func(repository attestation.Repository) fnOpt {
	return func(a *Ampel) error {
		return a.Collector.AddRepository(repository)
	}
}

var WithCollectors = func(repos []attestation.Repository) fnOpt {
	return func(a *Ampel) error {
		return a.Collector.AddRepository(repos...)
	}
}

var WithKeys = func(keys ...key.PublicKeyProvider) fnOpt {
	return func(a *Ampel) error {
		a.Collector.AddKeys(keys...)
		return nil
	}
}

// WithSignatureVerifier hands the collectors a verifier for the
// signatures they check themselves, the sigstore bundles found next to
// artifacts, in place of the one shared by the process. It is the
// verifier to set in VerificationOptions.SignatureVerifier as well, which
// verifies the attestations: given here, the collectors have it before
// anything is fetched. A nil verifier changes nothing.
var WithSignatureVerifier = func(v *signer.Verifier) fnOpt {
	return func(a *Ampel) error {
		if v != nil {
			a.Collector.SetVerifier(v)
		}
		return nil
	}
}

// WithCollectorInit adds a collector from an init string
var WithCollectorInit = func(init string) fnOpt {
	return func(ampel *Ampel) error {
		if err := ampel.Collector.AddRepositoryFromString(init); err != nil {
			return err
		}
		return nil
	}
}

// WithCollectorInit adds multiple collectors from a list of init strings
var WithCollectorInits = func(init []string) fnOpt {
	return func(ampel *Ampel) error {
		for _, s := range init {
			if err := ampel.Collector.AddRepositoryFromString(s); err != nil {
				return err
			}
		}
		return nil
	}
}

// WithPublisherInit adds an emitter from an init string ("moniker:spec"). The
// emitter is built when the verifier is created, after the default emitter
// types are registered.
var WithPublisherInit = func(init string) fnOpt {
	return func(ampel *Ampel) error {
		ampel.publisher.AddEmitterInit(init)
		return nil
	}
}

// WithPublisherInits adds multiple emitters from a list of init strings.
var WithPublisherInits = func(init []string) fnOpt {
	return func(ampel *Ampel) error {
		ampel.publisher.AddEmitterInit(init...)
		return nil
	}
}

// WithDefaultPublishers controls whether the built-in emitter types are
// registered when the verifier is created. It is enabled by default; pass false
// to manage the emitter registry yourself.
var WithDefaultPublishers = func(load bool) fnOpt {
	return func(ampel *Ampel) error {
		ampel.publisher.SetLoadDefaults(load)
		return nil
	}
}

// Ampel is the attestation verifier
type Ampel struct {
	impl      AmpelVerifier
	Collector *collector.Agent
	publisher *publisher.Publisher
}
