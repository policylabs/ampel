// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package protobom

import (
	"bytes"
	"slices"

	"cel.dev/cel-go/cel"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/cyclonedx"
	"github.com/policylabs/collector/predicate/spdx"
	"github.com/policylabs/collector/predicate/spdx3"
	papi "github.com/policylabs/policy/api/v1"
	"github.com/protobom/cel/pkg/elements"
	"github.com/protobom/cel/pkg/library"
	"github.com/protobom/protobom/pkg/reader"
	"github.com/sirupsen/logrus"

	api "github.com/policylabs/ampel/pkg/api/v1"
	"github.com/policylabs/ampel/pkg/evaluator/class"
)

// Identity is the plugin's identity, what a policy names in its runtime to
// require it (cel@v1?plugin:protobom=v1).
//
// v1 is the protobom CEL library that lets an expression read every field
// of the data model, among them a person's url and the document types, and
// whose author, supplier and originator functions return people an
// expression can look into. A policy that depends on any of that requires
// protobom=v1, and an engine with the older library refuses it instead of
// failing on a missing key.
var Identity = class.MustParseIdentity("protobom@v1")

// sbomPredicateTypes lists the SBOM predicate types protobom's reader can
// parse into a document. Predicates of any other type are not SBOMs and never
// reach the sboms variable.
var sbomPredicateTypes = []attestation.PredicateType{
	spdx.PredicateType,
	spdx3.PredicateType,
	cyclonedx.PredicateType,
}

func New() *Plugin {
	return &Plugin{}
}

type Plugin struct{}

func (h *Plugin) Capabilities() []api.Capability {
	return []api.Capability{
		api.CapabilityEvalEnginePlugin,
	}
}

func (p *Plugin) CanRegisterFor(c class.Class) bool {
	return c.Name() == "cel"
}

// The SBOMs found among the predicates are in two variables.
const (
	// sbomsVariable holds them as a list, in the order of their predicates.
	sbomsVariable = "sboms"

	// sbomsByIndexVariable holds them as a map from their position in that
	// list to the document. It is the variable of the protobom library,
	// under another name.
	sbomsByIndexVariable = "sbomsByIndex"
)

// Library returns the protobom CEL library, with the sboms variable declared
// as what VarValues binds to it: the list of the documents.
//
// The library declares its variable of the documents as a map from an index
// to a document, and under the name sboms that declaration was checked
// against a list. It let through expressions that cannot be evaluated and
// rejected those that can: looping over the documents did not compile, as
// the loop variable was taken for the index, and looping over the indexes
// compiled and then failed on a document. A variable cannot be declared
// twice, so the library's takes another name, where it is bound to a map,
// and sboms is declared here as the list it has always been.
func (p *Plugin) Library() cel.EnvOption {
	lib := library.NewProtobom(library.WithDocsVarName(sbomsByIndexVariable)).EnvOption()
	sboms := cel.Variable(sbomsVariable, cel.ListType(elements.DocumentType))
	return func(env *cel.Env) (*cel.Env, error) {
		env, err := lib(env)
		if err != nil {
			return nil, err
		}
		return sboms(env)
	}
}

func (p *Plugin) VarValues(_ *papi.Policy, _ attestation.Subject, preds []attestation.Predicate) map[string]any {
	sbomList := []any{}
	sbomsByIndex := map[int64]any{}
	r := reader.New()
	logrus.Debugf("Inserting protobom vars (from %d predicates)", len(preds))
	for _, pred := range preds {
		if !slices.Contains(sbomPredicateTypes, pred.GetType()) {
			continue
		}
		doc, err := r.ParseStream(bytes.NewReader(pred.GetData()))
		if err != nil {
			// we cannot return errs so..
			continue
		}
		document := &elements.Document{
			Document: doc,
		}
		sbomsByIndex[int64(len(sbomList))] = document
		sbomList = append(sbomList, document)
	}

	return map[string]any{
		"protobom":           elements.Protobom{},
		sbomsVariable:        sbomList,
		sbomsByIndexVariable: sbomsByIndex,
	}
}

func (p *Plugin) Identity() *class.Identity {
	return Identity
}
