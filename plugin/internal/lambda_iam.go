// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import "strings"

// lambdaPolicyScope is the input to lambdaExtraPolicy, named rather than
// positional because four of its five fields are []string and a call site
// with four bare slice arguments is unreadable and easy to transpose.
type lambdaPolicyScope struct {
	// BaseActions are granted on "*" — actions that cannot be usefully
	// resource-scoped for Lambda (the ec2 ENI actions: the ENIs do not exist
	// until AWS creates them, and their ids are unknown at policy-authoring
	// time).
	BaseActions []string

	// LogActions are granted on LogGroupARNs — the function's own log group,
	// not every log group in the account.
	LogActions   []string
	LogGroupARNs []string

	// SecretARNs are the secrets THIS stack provisioned and handed to the
	// function as env vars.
	SecretARNs []string

	// ExtraActions is cloudExtras.awsRoles, granted on "*".
	ExtraActions []string
}

// lambdaExtraPolicy builds the lambda execution role's custom policy with
// `secretsmanager:*` and `logs:*` scoped to the resources THIS stack created,
// instead of every secret and every log group in the account.
//
// The statement helpers it reuses (ecsIAMStatement / ecsPolicyJSON) carry an
// `ecs` prefix for historical reasons — they are plain JSON builders with
// nothing ECS-specific in them, and duplicating them per compute template
// would be two shapes of the same policy document to keep in sync.
//
// Why this matters (incident 2027-01-01, AWS account 645119433725): the
// unconditional policy grants GetSecretValue on "*", so ANY lambda in the
// account can read EVERY secret in it — including other stacks' database
// passwords and signing keys. An attacker who reaches one function's
// credentials (a leaked execution-role session, an SSRF, an argv injection)
// reads the whole account's secret material, which is precisely what
// happened: four sessions of a `runtime-lambda--staging` execution role were
// used from the intruder's IP, and that role could read everything.
//
// Scoping is gated on cloudExtras.leastPrivilegeRoles, the same opt-in flag
// the ecs-fargate path already uses (ecsExecutionPolicy), because a stack
// whose code reads a secret it did NOT declare through `${secret:…}` would
// start getting AccessDenied. Defaulting it on would break those stacks on
// their next deploy with no warning; the flag makes it a deliberate,
// per-stack move with an obvious way back.
//
// Empty SecretARNs means the function declared no secrets at all: the
// statement is then omitted entirely rather than emitted with an empty
// Resource list, which AWS rejects.
//
// ExtraActions (cloudExtras.awsRoles) keeps "*": it is an explicit,
// free-form request from the stack author for additional permissions, so
// narrowing it here would silently break whatever it was added for. A stack
// that puts `secretsmanager:GetSecretValue` in awsRoles therefore opts back
// into account-wide read, visibly, in its own descriptor. It also stays in
// its OWN statement — folding it into a scoped one would widen that scope.
func lambdaExtraPolicy(scope lambdaPolicyScope) string {
	statements := make([]ecsIAMStatement, 0, 4)
	if len(scope.BaseActions) > 0 {
		statements = append(statements, ecsIAMStatement{"Allow", scope.BaseActions, []string{"*"}})
	}
	if len(scope.LogActions) > 0 {
		resources := scope.LogGroupARNs
		if len(resources) == 0 {
			// Defensive only: the template always knows its log group. If the
			// ARN ever resolved empty we widen rather than emit an invalid
			// empty Resource — a function that cannot write logs at all is
			// harder to diagnose than one that can write too many.
			resources = []string{"*"}
		}
		statements = append(statements, ecsIAMStatement{"Allow", scope.LogActions, resources})
	}
	if len(scope.SecretARNs) > 0 {
		statements = append(statements, ecsIAMStatement{
			"Allow",
			[]string{"secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"},
			scope.SecretARNs,
		})
	}
	if len(scope.ExtraActions) > 0 {
		statements = append(statements, ecsIAMStatement{"Allow", scope.ExtraActions, []string{"*"}})
	}
	return ecsPolicyJSON(statements)
}

// lambdaLogGroupARNs turns a CloudWatch log-group ARN into the pair IAM wants:
// the group itself (for CreateLogStream / DescribeLogStreams) and its streams
// (for PutLogEvents). The AWS provider returns the group ARN with a trailing
// ":*" on some resource shapes and without it on others, so normalise first
// instead of guessing which one this provider version hands back.
//
// The function's ONLY log destination is this group: the template pins
// LoggingConfig.LogGroup to `<resScope>-access-logs`, so Lambda never
// auto-creates `/aws/lambda/<fn>` and there is nothing else to allow.
func lambdaLogGroupARNs(logGroupARN string) []string {
	base := strings.TrimSuffix(logGroupARN, ":*")
	if base == "" {
		return nil
	}
	return []string{base, base + ":*"}
}
