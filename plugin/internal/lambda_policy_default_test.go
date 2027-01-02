// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strings"
	"testing"
)

// Source lints over the aws-lambda template itself.
//
// lambda_iam_test.go pins what the policy BUILDERS produce. These pin that the
// template actually reaches them — the two ways the 2027-01-01 incident could
// come back that no test of a pure function can see:
//
//   - the wildcard document becoming the default again, by re-gating the
//     scoped branch on a flag nobody sets (which is exactly how #39/#40 left
//     it), or by authoring a `"Resource": "*"` policy in the template again;
//   - a new secret being appended to `secrets` BELOW the point where the
//     policy collects their ARNs, so the function gets the secret as an env
//     var but no permission to read it, and AccessDenies at cold start.
//
// Both are review-time mistakes in a 500-line template, which is what a lint
// is for. The in-code comment at the policy block promises this file by name.
const lambdaTemplateFile = "aws_lambda.go"

// lambdaTemplateSource parses the template and returns its AST plus its
// source with COMMENTS STRIPPED. The comments discuss the wildcard policy at
// length on purpose; matching against them would fail a correct file.
func lambdaTemplateSource(t *testing.T) (*token.FileSet, *ast.File, string) {
	t.Helper()
	fset := token.NewFileSet()
	// No parser.ParseComments: comments are then not retained, and printing
	// the file back gives comment-free source.
	file, err := parser.ParseFile(fset, lambdaTemplateFile, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", lambdaTemplateFile, err)
	}
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, file); err != nil {
		t.Fatalf("print %s: %v", lambdaTemplateFile, err)
	}
	return fset, file, buf.String()
}

// lambdaFuncDecl returns the Lambda() template function.
func lambdaFuncDecl(t *testing.T, file *ast.File) *ast.FuncDecl {
	t.Helper()
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Name.Name == "Lambda" {
			return fn
		}
	}
	t.Fatalf("func Lambda not found in %s — this lint is matching nothing", lambdaTemplateFile)
	return nil
}

// The template must not author a PERMISSIONS policy of its own any more: the
// only two producers are lambdaPolicyFor (default) and lambdaWildcardPolicy
// (opt-out), both in lambda_iam.go and both covered by tests. A hand-rolled
// `{"Effect": "Allow", "Resource": "*"}` map back in the template is how the
// wildcard grant would return without any test noticing.
//
// `"Resource"` is the marker, not `"Effect"`/`"Statement"`: the execution
// role's ASSUME-ROLE trust policy is inline in the template and belongs there
// — it names who may assume the role (lambda.amazonaws.com) and grants no
// resources at all, so it has no Resource key to trip this.
func TestLambdaTemplateAuthorsNoPolicyDocument(t *testing.T) {
	_, _, src := lambdaTemplateSource(t)

	if strings.Contains(src, `"Resource"`) {
		t.Errorf(`%s names "Resource" — it is authoring a permissions policy itself. Policy JSON belongs in lambda_iam.go, where it is tested.`,
			lambdaTemplateFile)
	}
	if !strings.Contains(src, "lambdaPolicyFor(") {
		t.Errorf("%s no longer calls lambdaPolicyFor — the scoped document is the DEFAULT and nothing else produces it",
			lambdaTemplateFile)
	}
	// Anti-vacuity: if the trust policy ever moves out too, the Resource check
	// above is still meaningful, but the reader should know this file no
	// longer contains the one document it is ALLOWED to contain.
	if !strings.Contains(src, "sts:AssumeRole") {
		t.Logf("note: %s no longer contains the assume-role trust policy; check this lint still matches the right file",
			lambdaTemplateFile)
	}
}

// The scoped policy must not be gated on cloudExtras.leastPrivilegeRoles
// again. That is not a style preference: an opt-in left 21 wildcard policies
// live in account 645119433725, each one due to be rewritten back to "*" by
// its stack's next deploy. WildcardLambdaPolicy is the one permitted branch,
// and it goes the other way — you opt OUT, loudly.
func TestLambdaPolicyIsNotGatedOnAnOptInFlag(t *testing.T) {
	_, _, src := lambdaTemplateSource(t)

	if strings.Contains(src, "LeastPrivilegeRoles") {
		t.Errorf("%s reads LeastPrivilegeRoles again — the lambda policy must be scoped with no flag set (incident 2027-01-01)",
			lambdaTemplateFile)
	}
	if !strings.Contains(src, "WildcardLambdaPolicy") {
		t.Errorf("%s no longer offers the wildcardLambdaPolicy opt-out — a stack that regresses then has no way back",
			lambdaTemplateFile)
	}
	if !strings.Contains(src, "Log.Warn(") {
		t.Errorf("%s stopped warning on the wildcard opt-out — a stack carrying it has to be visible in every deploy log",
			lambdaTemplateFile)
	}
}

// ORDERING: the policy names the ARNs of the secrets in `secrets`, so every
// `secrets = append(...)` has to happen ABOVE the loop that collects them.
// A secret appended below it is handed to the function as an env var with no
// permission to read it — the failure appears at cold start, in production,
// not at deploy time.
func TestLambdaSecretARNCollectionFollowsEverySecretAppend(t *testing.T) {
	fset, file, _ := lambdaTemplateSource(t)
	fn := lambdaFuncDecl(t, file)

	var (
		appends   []token.Pos
		collectAt token.Pos
	)
	ast.Inspect(fn, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			// `secrets = append(secrets, …)`
			if len(node.Lhs) == 1 {
				if id, ok := node.Lhs[0].(*ast.Ident); ok && id.Name == "secrets" {
					appends = append(appends, node.Pos())
				}
			}
		case *ast.RangeStmt:
			// `for _, secret := range secrets { secretARNs = append(…) }` —
			// identified by what it builds, because the template ranges over
			// `secrets` more than once (env vars too).
			if id, ok := node.X.(*ast.Ident); !ok || id.Name != "secrets" {
				return true
			}
			ast.Inspect(node.Body, func(inner ast.Node) bool {
				if id, ok := inner.(*ast.Ident); ok && id.Name == "secretARNs" {
					collectAt = node.Pos()
					return false
				}
				return true
			})
		}
		return true
	})

	// Anti-vacuity: the template provisions the bundle secret, the parent's
	// context secrets and the stack's own values. If this count drops, the
	// matcher has gone stale and the lint is passing on nothing.
	if len(appends) < 3 {
		t.Fatalf("found only %d assignments to `secrets` in Lambda() — expected at least 3 (bundle, parent context, own values); the lint has gone stale",
			len(appends))
	}
	if collectAt == token.NoPos {
		t.Fatal("no `range secrets` loop collecting secretARNs found in Lambda() — the lint has gone stale")
	}

	for _, pos := range appends {
		if pos > collectAt {
			t.Errorf("%s: a secret is appended to `secrets` at %s, BELOW the policy's ARN collection at %s — the function gets that secret as an env var but AccessDenies reading it at cold start. Move the append above the policy block.",
				lambdaTemplateFile, fset.Position(pos), fset.Position(collectAt))
		}
	}
}
