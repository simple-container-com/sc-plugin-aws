// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	lambdaTestLogGroupARN = "arn:aws:logs:eu-central-1:123456789012:log-group:stack-a--staging-access-logs"
	lambdaTestSecretARN   = "arn:aws:secretsmanager:eu-central-1:123456789012:secret:stack-a--staging--values--TOKEN-AbCdEf"
	lambdaTestSecretARN2  = "arn:aws:secretsmanager:eu-central-1:123456789012:secret:stack-a--staging--values--OTHER-GhIjKl"
)

// lambdaTestBaseActions / lambdaTestLogActions mirror the call site, kept here
// so the tests state the expected shape rather than importing it.
var (
	lambdaTestBaseActions = []string{"ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface"}
	lambdaTestLogActions  = []string{"logs:CreateLogStream", "logs:PutLogEvents"}
)

// lambdaTestScope is the fully-populated scope; each test overrides the one
// field it is about, so a new field cannot silently go untested everywhere.
func lambdaTestScope() lambdaPolicyScope {
	return lambdaPolicyScope{
		BaseActions:  lambdaTestBaseActions,
		LogActions:   lambdaTestLogActions,
		LogGroupARNs: lambdaLogGroupARNs(lambdaTestLogGroupARN),
		SecretARNs:   []string{lambdaTestSecretARN, lambdaTestSecretARN2},
	}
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
	scope := lambdaTestScope()

	var sawSecrets bool
	for _, s := range lambdaPolicyDoc(t, lambdaExtraPolicy(scope)) {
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
			if len(s.Resource) != len(scope.SecretARNs) {
				t.Fatalf("want the %d stack secret ARNs, got %v", len(scope.SecretARNs), s.Resource)
			}
			for i, want := range scope.SecretARNs {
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
	scope := lambdaTestScope()
	scope.SecretARNs = nil
	policy := lambdaExtraPolicy(scope)

	if strings.Contains(policy, "secretsmanager:") {
		t.Fatalf("secretsmanager statement emitted for a stack with no secrets: %s", policy)
	}
	for _, s := range lambdaPolicyDoc(t, policy) {
		if len(s.Resource) == 0 {
			t.Fatalf("statement with an empty Resource list would be rejected by IAM: %+v", s)
		}
	}
}

// Logs go to the function's OWN log group, not every log group in the account.
// Account-wide logs:* lets a compromised function read nothing, but it does let
// it write into (and create) any other stack's log group — forging or drowning
// another service's audit trail.
func TestLambdaExtraPolicyLogsAreGroupScoped(t *testing.T) {
	want := map[string]bool{
		lambdaTestLogGroupARN:        false,
		lambdaTestLogGroupARN + ":*": false,
	}

	var sawLogs bool
	for _, s := range lambdaPolicyDoc(t, lambdaExtraPolicy(lambdaTestScope())) {
		for _, a := range s.Action {
			if !strings.HasPrefix(a, "logs:") {
				continue
			}
			sawLogs = true
			for _, r := range s.Resource {
				if r == "*" {
					t.Fatalf("logs granted on %q — any log group in the account is writable: %+v", r, s)
				}
				if _, ok := want[r]; !ok {
					t.Errorf("unexpected log resource %q", r)
					continue
				}
				want[r] = true
			}
		}
	}
	if !sawLogs {
		t.Fatal("no logs statement at all — the function would be unable to log")
	}
	for arn, seen := range want {
		if !seen {
			// PutLogEvents needs the ":*" stream form, CreateLogStream the bare
			// group form. Missing either breaks logging at runtime, silently.
			t.Errorf("log resource %q missing from the policy", arn)
		}
	}
}

// lambdaLogGroupARNs normalises whichever form the provider hands back, so the
// policy does not end up with "...:log-group:name:*:*" or a missing stream ARN.
func TestLambdaLogGroupARNsNormaliseTrailingWildcard(t *testing.T) {
	want := []string{lambdaTestLogGroupARN, lambdaTestLogGroupARN + ":*"}

	for _, in := range []string{lambdaTestLogGroupARN, lambdaTestLogGroupARN + ":*"} {
		got := lambdaLogGroupARNs(in)
		if len(got) != len(want) {
			t.Fatalf("lambdaLogGroupARNs(%q) = %v, want %v", in, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("lambdaLogGroupARNs(%q)[%d] = %q, want %q", in, i, got[i], want[i])
			}
		}
	}

	if got := lambdaLogGroupARNs(""); got != nil {
		t.Errorf("empty ARN should yield no resources, got %v", got)
	}
}

// Defensive fallback: an unresolvable log-group ARN must still produce a VALID
// policy. A function that cannot write logs at all is harder to diagnose than
// one that can write too many, so this widens rather than emitting an empty
// Resource list that IAM rejects outright.
func TestLambdaExtraPolicyFallsBackToWildcardWithoutLogGroup(t *testing.T) {
	scope := lambdaTestScope()
	scope.LogGroupARNs = nil

	var sawLogs bool
	for _, s := range lambdaPolicyDoc(t, lambdaExtraPolicy(scope)) {
		if len(s.Resource) == 0 {
			t.Fatalf("empty Resource list would be rejected by IAM: %+v", s)
		}
		for _, a := range s.Action {
			if strings.HasPrefix(a, "logs:") {
				sawLogs = true
			}
		}
	}
	if !sawLogs {
		t.Fatal("logs statement dropped entirely — the function would be unable to log")
	}
}

// The ENI actions cannot be resource-scoped for Lambda (the ENIs do not exist
// until AWS creates them), so they must keep "*" — dropping them breaks
// VPC-attached functions.
func TestLambdaExtraPolicyKeepsBaseActionsOnWildcard(t *testing.T) {
	stmts := lambdaPolicyDoc(t, lambdaExtraPolicy(lambdaTestScope()))

	for _, want := range lambdaTestBaseActions {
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
	scope := lambdaTestScope()
	scope.SecretARNs = nil
	scope.ExtraActions = []string{"s3:GetObject", "sqs:SendMessage"}

	stmts := lambdaPolicyDoc(t, lambdaExtraPolicy(scope))
	for _, want := range scope.ExtraActions {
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

	// And they must not be merged into a scoped statement, which would widen it.
	scoped := lambdaTestScope()
	scoped.ExtraActions = []string{"s3:GetObject"}
	for _, s := range lambdaPolicyDoc(t, lambdaExtraPolicy(scoped)) {
		var hasScoped, hasExtra bool
		for _, a := range s.Action {
			hasScoped = hasScoped || strings.HasPrefix(a, "secretsmanager:") || strings.HasPrefix(a, "logs:")
			hasExtra = hasExtra || a == "s3:GetObject"
		}
		if hasScoped && hasExtra {
			t.Fatalf("extra actions merged into a scoped statement, widening it: %+v", s)
		}
	}
}

// DescribeSecret is granted alongside GetSecretValue and must be scoped too —
// it leaks secret metadata (names, rotation config, tags) account-wide
// otherwise, which is how an attacker enumerates what to read next.
func TestLambdaExtraPolicyScopesDescribeSecret(t *testing.T) {
	scope := lambdaTestScope()
	scope.SecretARNs = []string{lambdaTestSecretARN}

	var sawDescribe bool
	for _, s := range lambdaPolicyDoc(t, lambdaExtraPolicy(scope)) {
		for _, a := range s.Action {
			if a != "secretsmanager:DescribeSecret" {
				continue
			}
			sawDescribe = true
			if len(s.Resource) != 1 || s.Resource[0] != lambdaTestSecretARN {
				t.Errorf("DescribeSecret is not stack-scoped: %v", s.Resource)
			}
		}
	}
	if !sawDescribe {
		t.Error("DescribeSecret dropped — the SDK's secret lookups would start failing")
	}
}
