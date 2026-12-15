// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package latest is a transformer that orders predicates by the value of an
// expression and keeps the latest of them: the newest statement of a thing
// that is attested again each time it changes, where the earlier statements
// are still found by the same subject.
//
// It is configured in the policy:
//
//	transformers:
//	  - id: internal:latest
//	    config:
//	      types: ["https://example.com/release/v1"]
//	      key:   predicate.data.name
//	      order: timestamp(predicate.data.modifiedAt)
//	      keep:  1
//
// order is a CEL expression evaluated on each predicate; its value is what
// the predicates are ordered by, the greatest first. key, when set, is a CEL
// expression that groups them: the latest are kept of each group, not of
// all. types limits the predicates the transformer touches to those types;
// every other predicate passes through as it is. keep is how many are kept
// of each group, 1 unless set; 0 keeps them all, ordered.
//
// Both expressions read `predicate` as a tenet does (predicate.data,
// predicate.predicate_type, predicate.verification) and `subject`. Runtime
// plugins, the context and the outputs are not available to them.
package latest

import (
	"errors"
	"fmt"
	"math"
	"slices"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"github.com/policylabs/attestation"
	"google.golang.org/protobuf/types/known/structpb"

	acel "github.com/policylabs/ampel/pkg/evaluator/cel"
)

const ClassName = "latest"

// The keys of the transformer's config.
const (
	configTypes = "types"
	configKey   = "key"
	configOrder = "order"
	configKeep  = "keep"
)

// ErrConfig is returned by Init when the policy's config for the
// transformer cannot be used.
var ErrConfig = errors.New("invalid latest transformer config")

func New() *Transformer {
	return &Transformer{}
}

// Transformer keeps the latest predicates of each group. See the package
// documentation for its config.
type Transformer struct {
	types []string
	keep  int
	env   *cel.Env
	order cel.Program
	key   cel.Program
}

// Init reads the transformer's config and compiles its expressions. The
// order expression is required: there is no default order.
func (t *Transformer) Init(config *structpb.Struct) error {
	fields := config.GetFields()
	for name := range fields {
		switch name {
		case configTypes, configKey, configOrder, configKeep:
		default:
			return fmt.Errorf("%w: unknown field %q", ErrConfig, name)
		}
	}

	t.types = nil
	if v, ok := fields[configTypes]; ok {
		list := v.GetListValue()
		if list == nil {
			return fmt.Errorf("%w: %s must be a list of predicate types", ErrConfig, configTypes)
		}
		for _, item := range list.GetValues() {
			s, ok := item.GetKind().(*structpb.Value_StringValue)
			if !ok || s.StringValue == "" {
				return fmt.Errorf("%w: %s must be a list of predicate types", ErrConfig, configTypes)
			}
			t.types = append(t.types, s.StringValue)
		}
	}

	t.keep = 1
	if v, ok := fields[configKeep]; ok {
		n, ok := v.GetKind().(*structpb.Value_NumberValue)
		if !ok || n.NumberValue < 0 || n.NumberValue != math.Trunc(n.NumberValue) || n.NumberValue > math.MaxInt32 {
			return fmt.Errorf("%w: %s must be a whole number, zero or more", ErrConfig, configKeep)
		}
		t.keep = int(n.NumberValue)
	}

	env, err := acel.NewPredicateEnvironment()
	if err != nil {
		return err
	}
	t.env = env

	order, err := expression(fields, configOrder)
	if err != nil {
		return err
	}
	if order == "" {
		return fmt.Errorf("%w: %s is required: the expression the predicates are ordered by", ErrConfig, configOrder)
	}
	if t.order, err = t.compile(configOrder, order); err != nil {
		return err
	}

	t.key = nil
	key, err := expression(fields, configKey)
	if err != nil {
		return err
	}
	if key != "" {
		if t.key, err = t.compile(configKey, key); err != nil {
			return err
		}
	}
	return nil
}

// expression reads an expression of the config: a string, empty when the
// field is not set.
func expression(fields map[string]*structpb.Value, name string) (string, error) {
	v, ok := fields[name]
	if !ok {
		return "", nil
	}
	s, ok := v.GetKind().(*structpb.Value_StringValue)
	if !ok {
		return "", fmt.Errorf("%w: %s must be a CEL expression", ErrConfig, name)
	}
	return s.StringValue, nil
}

func (t *Transformer) compile(name, code string) (cel.Program, error) {
	ast, iss := t.env.Compile(code)
	if iss.Err() != nil {
		return nil, fmt.Errorf("%w: compiling %s: %w", ErrConfig, name, iss.Err())
	}
	prg, err := t.env.Program(ast)
	if err != nil {
		return nil, fmt.Errorf("%w: compiling %s: %w", ErrConfig, name, err)
	}
	return prg, nil
}

// entry is a predicate the transformer orders: where it was in the input,
// the group it is of and the value it is ordered by, nil when the order
// expression gave none.
type entry struct {
	index int
	group string
	order ref.Val
}

// Mutate keeps the latest predicates of each group and passes the rest of
// the input through. The kept predicates of a group take the place of the
// group's first, the greatest order first; predicates of other types stay
// where they were. The subject is never changed.
//
// A predicate whose order expression fails or gives null has no place in
// the order: it goes after every predicate that has one and never displaces
// it. Predicates that order the same keep the order they came in. Two
// groups are errors, since nothing says which of their predicates is the
// latest: one whose order values cannot be compared with each other (a
// string and a timestamp), and one that has to lose predicates and has an
// order value for none (an expression that reads a field no predicate
// has).
func (t *Transformer) Mutate(subject attestation.Subject, predicates []attestation.Predicate) (attestation.Subject, []attestation.Predicate, error) {
	if t.order == nil {
		return nil, nil, errors.New("latest transformer not initialized")
	}
	subjectValue, err := acel.SubjectValue(subject)
	if err != nil {
		return nil, nil, err
	}

	groups := map[string][]entry{}
	for i, p := range predicates {
		if len(t.types) > 0 && !slices.Contains(t.types, string(p.GetType())) {
			continue
		}
		value, err := acel.PredicateValue(p)
		if err != nil {
			return nil, nil, fmt.Errorf("predicate #%d: %w", i, err)
		}
		vars := map[string]any{acel.VarNamePredicate: value, acel.VarNameSubject: subjectValue}

		e := entry{index: i, order: evaluate(t.order, vars)}
		if t.key != nil {
			// A predicate with no key is of the group of those without one.
			if k := evaluate(t.key, vars); k != nil {
				e.group = fmt.Sprintf("%s:%v", k.Type().TypeName(), k.Value())
			}
		}
		groups[e.group] = append(groups[e.group], e)
	}

	// kept is, by the index of a group's first predicate, the predicates
	// that take its place; dropped are the indexes that go.
	kept := map[int][]attestation.Predicate{}
	dropped := map[int]bool{}
	for _, group := range groups {
		first := group[0].index
		if t.keep > 0 && len(group) > t.keep && !slices.ContainsFunc(group, func(e entry) bool { return e.order != nil }) {
			return nil, nil, fmt.Errorf(
				"choosing the latest of %d predicates: the %s expression gave a value for none of them",
				len(group), configOrder,
			)
		}
		if err := sortLatestFirst(group); err != nil {
			return nil, nil, err
		}
		for i, e := range group {
			dropped[e.index] = true
			if t.keep == 0 || i < t.keep {
				kept[first] = append(kept[first], predicates[e.index])
			}
		}
	}

	out := make([]attestation.Predicate, 0, len(predicates))
	for i, p := range predicates {
		if k, ok := kept[i]; ok {
			out = append(out, k...)
			continue
		}
		if !dropped[i] {
			out = append(out, p)
		}
	}
	return subject, out, nil
}

// evaluate runs an expression and returns its value, or nil when it fails
// or gives null: a predicate that lacks the field the expression reads has
// no value, which is not an error of the policy.
func evaluate(prg cel.Program, vars map[string]any) ref.Val {
	val, _, err := prg.Eval(vars)
	if err != nil || val == nil || types.IsError(val) || types.IsUnknown(val) || val.Type() == types.NullType {
		return nil
	}
	return val
}

// sortLatestFirst orders a group by its order values, the greatest first,
// those without one last, ties as they came.
func sortLatestFirst(group []entry) error {
	var failed error
	slices.SortStableFunc(group, func(a, b entry) int {
		switch {
		case a.order == nil && b.order == nil:
			return 0
		case a.order == nil:
			return 1
		case b.order == nil:
			return -1
		}
		comparer, ok := a.order.(traits.Comparer)
		if !ok {
			failed = fmt.Errorf("ordering predicates: a %s cannot be ordered", a.order.Type().TypeName())
			return 0
		}
		res, ok := comparer.Compare(b.order).(types.Int)
		if !ok {
			failed = fmt.Errorf(
				"ordering predicates: a %s cannot be compared with a %s",
				a.order.Type().TypeName(), b.order.Type().TypeName(),
			)
			return 0
		}
		return -int(res)
	})
	return failed
}
