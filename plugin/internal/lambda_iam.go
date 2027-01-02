// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"encoding/json"
	"strings"
)

// The action sets the lambda execution policy is built from. Package-level so
// the call site and the tests name the same lists — a test that restates them
// passes while the real policy drifts.
var (
	// lambdaBaseActions cannot be usefully resource-scoped for Lambda: the
	// ENIs do not exist until AWS creates them, and their ids are unknown at
	// policy-authoring time. They keep "*", in their own statement.
	lambdaBaseActions = []string{
		"ec2:DescribeNetworkInterfaces",
		"ec2:CreateNetworkInterface",
		"ec2:DeleteNetworkInterface",
		"ec2:DescribeInstances",
		"ec2:AttachNetworkInterface",
	}

	// lambdaLogActions are scoped to the function's own log group.
	lambdaLogActions = []string{
		"logs:CreateLogStream",
		"logs:CreateLogGroup",
		"logs:DescribeLogStreams",
		"logs:PutLogEvents",
	}

	// lambdaSecretActions are scoped to the secrets this stack provisioned.
	lambdaSecretActions = []string{
		"secretsmanager:GetSecretValue",
		"secretsmanager:DescribeSecret",
	}
)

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

// lambdaPolicyFor builds the `<resScope>-xpolicy` document a normal deploy
// produces, from inputs that have already resolved: the ARNs of the secrets
// this stack provisioned, the function's log-group ARN, and
// cloudExtras.awsRoles.
//
// Every secret the template creates is in secretARNs — whether its value came
// from the stack's own `${secret:…}` values, from a resource the PARENT stack
// provisioned (params.ComputeContext.SecretEnvVariables(), e.g. a mongodb URI),
// from a Component's config, or from the single bundle secret in
// cloudExtras.secretsBundle mode. They differ only in the SecretsManager NAME
// they get; all four are provisioned by this template and collected into the
// same slice that feeds the function's env vars, so all four stay readable.
// That property is what makes this safe to have on by default, and it is
// pinned by the tests rather than left to inspection.
func lambdaPolicyFor(secretARNs []string, logGroupARN string, extraActions []string) string {
	return lambdaExtraPolicy(lambdaPolicyScope{
		BaseActions:  lambdaBaseActions,
		LogActions:   lambdaLogActions,
		LogGroupARNs: lambdaLogGroupARNs(logGroupARN),
		SecretARNs:   secretARNs,
		ExtraActions: extraActions,
	})
}

// lambdaWildcardPolicy is the pre-2027-01-02 document, reachable only through
// cloudExtras.wildcardLambdaPolicy. Kept byte-identical to what that code
// emitted — same single statement, same action order, same map marshalling —
// so setting the flag on a stack that regressed produces no IAM diff against
// what it was running before.
//
// It grants secretsmanager and logs on "*": read every secret in the AWS
// account, write every log group in it. See CloudExtras.WildcardLambdaPolicy.
func lambdaWildcardPolicy(extraActions []string) string {
	actions := []string{
		"secretsmanager:GetSecretValue",
		"secretsmanager:DescribeSecret",
		"logs:CreateLogStream",
		"logs:CreateLogGroup",
		"logs:DescribeLogStreams",
		"logs:PutLogEvents",
		"ec2:DescribeNetworkInterfaces",
		"ec2:CreateNetworkInterface",
		"ec2:DeleteNetworkInterface",
		"ec2:DescribeInstances",
		"ec2:AttachNetworkInterface",
	}
	actions = append(actions, extraActions...)
	policy := map[string]interface{}{
		"Version": "2012-10-17",
		"Statement": []map[string]any{
			{
				"Effect":   "Allow",
				"Resource": "*",
				"Action":   actions,
			},
		},
	}
	// All values are strings and slices; marshaling cannot fail.
	policyJSON, _ := json.Marshal(policy)
	return string(policyJSON)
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
// This is now what a normal deploy produces. It was gated on
// cloudExtras.leastPrivilegeRoles when it landed (#39/#40), on the argument
// that a stack reading a secret it did NOT declare through `${secret:…}`
// would start getting AccessDenied, so the move should be deliberate and
// per-stack. The incident review rejected that trade: an opt-in flag nobody
// sets leaves the account exactly as exposed as before — 21 wildcard policies
// were still live, and every one of them would have been REWRITTEN back to
// "*" by its stack's next deploy, undoing the manual remediation. The
// AccessDenied risk is real but it is loud, immediate and recoverable in one
// flag; the wildcard risk is silent and account-wide. So the default is
// scoped, and cloudExtras.wildcardLambdaPolicy is the documented, warned-about
// way back for a stack that genuinely needs the old document.
//
// Empty SecretARNs means the function declared no secrets at all: the
// statement is then omitted entirely rather than emitted with an empty
// Resource list, which AWS rejects.
//
// ExtraActions (cloudExtras.awsRoles) keeps "*": it is an explicit,
// free-form request from the stack author for additional permissions, so
// narrowing it here would silently break whatever it was added for. A stack
// that puts `secretsmanager:GetSecretValue` in awsRoles therefore opts back
// into account-wide read, visibly, in its own descriptor — and that is the
// narrow escape hatch to reach for before WildcardLambdaPolicy. It also stays
// in its OWN statement — folding it into a scoped one would widen that scope.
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
			lambdaSecretActions,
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
