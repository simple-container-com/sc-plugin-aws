// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"encoding/json"
	"strings"
	"testing"
)

// lambdaBaseActions mirrors the non-secretsmanager actions the lambda
// execution role always needs; kept here so the tests state the expected
// shape rather than importing it from the call site.
var lambdaBaseActions = []string{
	"logs:CreateLogStream",
	"logs:PutLogEvents",
	"ec2:CreateNetworkInterface",
	"ec2:DeleteNetworkInterface",
}

func lambdaPolicyDoc(t *testing.T, policy string) []struct {
	Effect   string
	Action   []string
	Resource []string
} {
	t.Helper()
	var doc struct {
		Version   string
		Statement []struct {
			Effect   string
			Action   []string
			Resource []string
		}
	}
	if err := json.Unmarshal([]byte(policy), &doc); err != nil {
		t.Fatalf("policy is not valid JSON: %v\n%s", err, policy)
	}
	if doc.Version != "2012-10-17" {
		t.Fatalf("unexpected policy version %q", doc.Version)
	}
	return doc.Statement
}

// The whole point of the change: secretsmanager must name the stack's own
// secret ARNs, never "*". A regression here re-grants every lambda in the
// account read access to every secret in it (incident 2027-01-01).
func TestLambdaExtraPolicySecretsAreStackScoped(t *testing.T) {
	arns := []string{
		"arn:aws:secretsmanager:eu-central-1:123456789012:secret:stack-a--staging--values--TOKEN-AbCdEf",
		"arn:aws:secretsmanager:eu-central-1:123456789012:secret:stack-a--staging--values--OTHER-GhIjKl",
	}

	var sawSecrets bool
	for _, s := range lambdaPolicyDoc(t, lambdaExtraPolicy(lambdaBaseActions, nil, arns)) {
		for _, a := range s.Action {
			if !strings.HasPrefix(a, "secretsmanager:") {
				continue
			}
			sawSecrets = true
			for _, r := range s.Resource {
				if r == "*" {
					t.Fatalf("secretsmanager granted on %q — every secret in the account is readable: %+v", r, s)
				}
			}
			if len(s.Resource) != len(arns) {
				t.Fatalf("want the %d stack secret ARNs, got %v", len(arns), s.Resource)
			}
			for i, want := range arns {
				if s.Resource[i] != want {
					t.Errorf("resource[%d] = %q, want %q", i, s.Resource[i], want)
				}
			}
		}
	}
	if !sawSecrets {
		t.Fatal("no secretsmanager statement at all — the function cannot read its own secrets")
	}
}

// A function that declares no secrets must get NO secretsmanager statement.
// An empty Resource list is rejected by IAM ("Policy statement must contain
// resources"), so the statement has to be dropped, not emitted empty.
func TestLambdaExtraPolicyOmitsSecretStatementWhenNoSecrets(t *testing.T) {
	policy := lambdaExtraPolicy(lambdaBaseActions, nil, nil)

	if strings.Contains(policy, "secretsmanager:") {
		t.Fatalf("secretsmanager statement emitted for a stack with no secrets: %s", policy)
	}
	for _, s := range lambdaPolicyDoc(t, policy) {
		if len(s.Resource) == 0 {
			t.Fatalf("statement with an empty Resource list would be rejected by IAM: %+v", s)
		}
	}
}

// Logging and ENI actions cannot be resource-scoped for Lambda (the ENIs do
// not exist until AWS creates them), so they must keep "*" — dropping them
// breaks VPC-attached functions and CloudWatch logging.
func TestLambdaExtraPolicyKeepsBaseActionsOnWildcard(t *testing.T) {
	stmts := lambdaPolicyDoc(t, lambdaExtraPolicy(lambdaBaseActions, nil, []string{
		"arn:aws:secretsmanager:eu-central-1:123456789012:secret:stack-a--staging--values--TOKEN-AbCdEf",
	}))

	for _, want := range lambdaBaseActions {
		var ok bool
		for _, s := range stmts {
			for _, a := range s.Action {
				if a != want {
					continue
				}
				if len(s.Resource) != 1 || s.Resource[0] != "*" {
					t.Errorf("%s should stay on \"*\", got %v", want, s.Resource)
				}
				ok = true
			}
		}
		if !ok {
			t.Errorf("base action %s missing from the policy", want)
		}
	}
}

// cloudExtras.awsRoles is an explicit request from the stack author for extra
// permissions. It keeps "*" — narrowing it would silently break whatever it
// was added for — which also means a stack CAN opt back into account-wide
// secret reads, visibly, by naming the action itself.
func TestLambdaExtraPolicyExtraActionsStayExplicit(t *testing.T) {
	policy := lambdaExtraPolicy(lambdaBaseActions, []string{"s3:GetObject", "sqs:SendMessage"}, nil)

	stmts := lambdaPolicyDoc(t, policy)
	for _, want := range []string{"s3:GetObject", "sqs:SendMessage"} {
		var ok bool
		for _, s := range stmts {
			for _, a := range s.Action {
				if a == want {
					ok = true
					if len(s.Resource) != 1 || s.Resource[0] != "*" {
						t.Errorf("extra action %s should be granted on \"*\", got %v", want, s.Resource)
					}
				}
			}
		}
		if !ok {
			t.Errorf("extra action %s was dropped — awsRoles must stay honoured", want)
		}
	}

	// And they must not be merged into the scoped secret statement.
	scoped := lambdaExtraPolicy(lambdaBaseActions, []string{"s3:GetObject"}, []string{"arn:aws:secretsmanager:eu-central-1:123456789012:secret:x-AbCdEf"})
	for _, s := range lambdaPolicyDoc(t, scoped) {
		var hasSecret, hasExtra bool
		for _, a := range s.Action {
			hasSecret = hasSecret || strings.HasPrefix(a, "secretsmanager:")
			hasExtra = hasExtra || a == "s3:GetObject"
		}
		if hasSecret && hasExtra {
			t.Fatalf("extra actions merged into the scoped secret statement, widening it: %+v", s)
		}
	}
}

// DescribeSecret is granted alongside GetSecretValue and must be scoped too —
// it leaks secret metadata (names, rotation config, tags) account-wide
// otherwise, which is how an attacker enumerates what to read next.
func TestLambdaExtraPolicyScopesDescribeSecret(t *testing.T) {
	arn := "arn:aws:secretsmanager:eu-central-1:123456789012:secret:stack-a--staging--values--TOKEN-AbCdEf"

	var sawDescribe bool
	for _, s := range lambdaPolicyDoc(t, lambdaExtraPolicy(lambdaBaseActions, nil, []string{arn})) {
		for _, a := range s.Action {
			if a != "secretsmanager:DescribeSecret" {
				continue
			}
			sawDescribe = true
			if len(s.Resource) != 1 || s.Resource[0] != arn {
				t.Errorf("DescribeSecret is not stack-scoped: %v", s.Resource)
			}
		}
	}
	if !sawDescribe {
		t.Error("DescribeSecret dropped — the SDK's secret lookups would start failing")
	}
}
