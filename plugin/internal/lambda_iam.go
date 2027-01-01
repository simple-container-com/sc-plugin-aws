// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

// lambdaExtraPolicy builds the lambda execution role's custom policy with
// `secretsmanager:*` scoped to the secrets THIS stack created, instead of
// every secret in the account.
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
// secretARNs are the exact ARNs of the SecretsManager secrets this template
// provisioned and handed to the function as env vars, so a correctly
// declared service needs nothing else. Empty secretARNs means the function
// declared no secrets at all: the statement is then omitted entirely rather
// than emitted with an empty Resource list, which AWS rejects.
//
// baseActions keeps "*" — logs:* and the ec2 ENI actions cannot be usefully
// resource-scoped for Lambda (the ENIs do not exist until AWS creates them,
// and their ids are not known at policy-authoring time).
//
// extraActions (cloudExtras.awsRoles) also keeps "*": it is an explicit,
// free-form request from the stack author for additional permissions, so
// narrowing it here would silently break whatever it was added for. A stack
// that puts `secretsmanager:GetSecretValue` in awsRoles therefore opts back
// into account-wide read, visibly, in its own descriptor.
func lambdaExtraPolicy(baseActions, extraActions, secretARNs []string) string {
	statements := []ecsIAMStatement{{"Allow", baseActions, []string{"*"}}}
	if len(secretARNs) > 0 {
		statements = append(statements, ecsIAMStatement{
			"Allow",
			[]string{"secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"},
			secretARNs,
		})
	}
	if len(extraActions) > 0 {
		statements = append(statements, ecsIAMStatement{"Allow", extraActions, []string{"*"}})
	}
	return ecsPolicyJSON(statements)
}
