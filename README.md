# sc-plugin-aws

The AWS plugin for Simple Container. Extracted from
`pkg/clouds/{aws,pulumi/aws}` + `cmd/cloud-helpers/` in
`simple-container-com/api` per Phase 3+ of the plugin-architecture
roadmap. Fifth plugin in the series (after cloudflare, yandex, cloudru,
mongodb).

Operators who deploy any of the AWS discriminators below in a parent
stack need this plugin loaded; see the
[Upgrading to Plugins](https://github.com/simple-container-com/api/blob/main/docs/docs/guides/upgrading-to-plugins.md)
guide — SC's parse-time fool-protection auto-resolves the latest
release unless an operator pins a specific version via
`plugins.aws.source.version`.

## Shipped scope (v1)

**Providers / state / secrets:**
- `aws` provider (`aws:index/provider:Provider`)
- `s3-bucket` state backend (via `aws-token` auth)
- `aws-kms` stack-secrets provider + the KMS-key resource that backs it

**Resources:**
- `s3-bucket` (access key rotation via `accessKeyVersion`; see
  [below](#s3-bucket-access-key-rotation-accesskeyversion); prefix-scoped
  extra credentials via `writers`; see
  [below](#s3-bucket-prefix-scoped-writers-writers))
- `ecr-repository`
- `aws-rds-postgres`
- `aws-rds-mysql`
- `aws-cloudtrail-security-alerts` (CloudTrail metric filters + alarms
  for SOC2 CC6.1 / CC7.1, ISO 27001 A.8.2 / A.8.15 / A.8.16)
- `aws-cloudtrail-trail` (a CloudTrail trail with its own private log
  bucket; see [below](#cloudtrail-trail-aws-cloudtrail-trail))
- `aws-ses-smtp-user` (Amazon SES SMTP credentials; see
  [below](#ses-smtp-credentials-aws-ses-smtp-user))
- `aws-ses-configuration-set` (SES configuration set publishing
  bounce/complaint events to SNS and HTTPS webhooks; see
  [below](#ses-configuration-set-with-sns-events-aws-ses-configuration-set))

**Templates:**
- `ecs-fargate` (cloud-compose)
- `aws-lambda` (single-image)
- `aws-static-website` (static-site)

**ComputeProcessors:** `s3-bucket`, `aws-rds-postgres`, `aws-rds-mysql`,
`aws-ses-smtp-user`, `aws-ses-configuration-set` — emit `<PREFIX>_HOST` / `_PORT` / `_USER` / `_PASSWORD` / `_URI` /
`_DB` env vars + resource tpl extensions to consuming compose/k3s
stacks via the Phase 1e proto ComputeProcess v2.

**Cloud helpers:** `sc-helper-aws-cloudwatch-alert-lambda` +
`sc-helper-aws-health-bridge-lambda` — the runtime handlers for
CloudWatch-alarm and AWS-Health-event notifications. These ship as the
separate `cloud-helpers` Lambda binary in this release.

## Deferred (follow-up)

- **PeerInvoke exposure** of `LookupSubnetsInAccount` +
  `NewVpcInAccount` so `sc-plugin-mongodb` v2 can broker a
  SecurityGroup + VpcEndpoint for PrivateLink without a Go-module
  dependency. Blocked on the `SCCore.PeerInvoke` callback RPC — only
  the plugin-side `BrokerAware` scaffold has shipped (api #509).

## Repo layout

```
sc-plugin-aws/
├── api/                               ← config tier. Own Go module; SC core imports it.
│   ├── init.go                        ← RegisterProviderConfig + RegisterPluginRequirement
│   ├── aws.go                         ← TemplateConfig, CloudExtras, SecurityGroup, SecretsBundle
│   ├── auth.go                        ← AccountConfig, state/secrets provider configs
│   ├── bucket.go / ecr_repository.go / rds_postgres.go / rds_mysql.go / aws_lambda.go
│   ├── ses_smtp_user.go
│   ├── ecs_fargate.go / static_website.go / cloudtrail_security_alerts.go / cloudtrail_trail.go
│   └── go.mod                         ← depends only on simple-container-com/api
└── plugin/                            ← driver tier. Own Go module; the plugin binary.
    ├── cmd/
    │   ├── sc-plugin-aws/main.go      ← gRPC plugin server over hashicorp/go-plugin
    │   └── cloud-helpers/main.go      ← AWS Lambda runtime for alert handlers
    ├── internal/                      ← lifted Pulumi driver code (ex pkg/clouds/pulumi/aws)
    │   ├── provider.go / bucket.go / aws_lambda.go / ecs_fargate.go / ...
    │   ├── compute_proc.go            ← S3 + RDS compute processors
    │   ├── ses_smtp_user.go           ← SES SMTP user + its compute processor
    │   └── helpers/                   ← CloudWatch-alert / Health-bridge Lambda handlers
    └── go.mod                         ← pulumi-aws + pulumi-awsx + aws-sdk-go-v2/cloudtrail
                                         + aws-sdk-go-v2/cloudwatchlogs + aws-lambda-go
```

## Binary payoff

Dropping the AWS driver tree + its helpers out of
`simple-container-com/api` cuts `dist/sc` by ~25-35 MB:
- `pulumi-aws/sdk/v6` v6.83.4 — the dominant delta (~75 MB in the
  module cache; ~20 MB of generated code in the sc binary itself)
- `pulumi-awsx/sdk/v2` v2.22.0 — ECS + ALB higher-level resources
- `aws-sdk-go-v2/service/cloudtrail` + `aws-sdk-go-v2/service/cloudwatchlogs`

What stays in SC core:
- `aws-sdk-go-v2` base + `/config` + `/credentials` + `/service/kms` —
  consumed by `pkg/api/secrets/scoped/{kms,opener}.go` for scopes.yaml
  per-value KMS encryption (the `awskms://` recipient URL scheme). This
  is a SEPARATE surface from the `aws-kms` Pulumi stack-secrets
  provider that moves with this plugin.

## Where tests live

Unit tests live inside their respective packages (`api/*_test.go`,
`plugin/internal/*_test.go`, `plugin/internal/helpers/*_test.go`).
Live end-to-end smokes happen against a staging stack from
`simple-container-com/api`'s own CI pipeline after an operator pins
`plugins.aws:` in the staging parent stack's `server.yaml`.

## Non-destroy invariant

Changing config in the parent stack **must not** replace any AWS
resource (S3 bucket, RDS instance, ECR repo, Lambda, ECS service,
CloudTrail trail, …). The migration from in-tree to plugin preserves
every URN. See
[`04-no-destroy-invariant.md`](https://github.com/simple-container-com/forge/blob/main/docs/design/2026-10-24/sc-plugin-architecture/04-no-destroy-invariant.md).

## Component resource naming on `aws-lambda`

A parent stack can host several SC Components dispatched into the
`aws-lambda` template. Every resource and export the template creates
is therefore named per Component:

| | client-stack deploy | Component dispatch |
|---|---|---|
| ECR repository | `<stack>-<stack>-ecr` | `<stack>-<component>-ecr` |
| execution role | `<stack>-execution-role` | `<stack>-<component>-execution-role` |
| function | `<stack>-callback` | `<stack>-<component>-callback` |
| log group | `<stack>-access-logs` | `<stack>-<component>-access-logs` |
| SecretsManager | `<stack>--<env>--…` | `<stack>-<component>--<env>--…` |
| URL export | `<stack>-<env>-function-url` | `<stack>-<component>-<env>-function-url` |

A client-stack deploy keeps the bare stack name and always will: every
deployed lambda's Pulumi state entries, AWS physical names and
`<stack>-<env>-function-url` export are keyed on it.

Before this scoping existed the template derived all of the above from
the stack name alone, so a parent stack could host exactly **one**
Component dispatched into `aws-lambda`. A second one collided on every
name — loudest on the ECR repository (`Duplicate resource URN
…::Repository::<stack>-<stack>`), and silently on the URL export (a map
set, so the last dispatch wins: two Components, one DNS target) and on
SecretsManager (two Components mapping a field to the same env var
share one secret, last writer winning).

### `legacyResourceNames: true`

Switching an ALREADY-DEPLOYED Component onto the scoped names is a pure
rename, and Pulumi matches resources by name — so the plan is an
independent create plus an independent **delete** of each live resource,
which SC core's destructive-rename guard refuses. Declare the flag on
that Component to keep its existing names:

```yaml
# .sc/stacks/<parent>/server.yaml
resources:
  resources:
    staging:
      resources:
        my-backup:
          type: sc-backup
          config:
            deployTo: lambda
            # Deployed before per-Component naming existed; keep the
            # un-scoped names so this provision is not a rename.
            legacyResourceNames: true
```

Any Component added afterwards gets scoped names and no longer collides
with it. Only declare it on a Component that is already live — on a new
one it puts it straight back into collision with the grandfathered one.

Dropping the flag later is a deliberate choice to take the replace: a
new Function URL (SC core rewires `ingress.hostname` in the same update)
and a fresh log group. Nothing stateful moves, because buckets and
databases are separate resources.

The flag must also appear in the Component plugin's
`ComponentAllowedOverrides` for its resource type — SC core dual-uses
that list as the allowed-top-level-keys validator for the component
config, even though the key is read here rather than by that plugin.

## Optional ECS hardening (S-03, S-12, S-13)

All flags below default to `false`. An unchanged existing stack keeps the
`origin/main` resources and properties: the shared execution/task role and its
permissions, security group rules and attachments, HTTP listener, public-IP
setting, and NLB without security groups. A domain alone does not enable TLS,
so existing Cloudflare Flexible SSL configurations continue using HTTP.

These opt-ins are **recommended for new stacks**. Enabling them on an existing
stack is an explicit migration; review its resource and permission changes first.
Set them in the consuming stack's `cloudExtras`:

```yaml
domain: app.example.com
cloudExtras:
  leastPrivilegeRoles: true
  restrictTaskIngress: true
  enableHTTPS: true
  disablePublicIPWithStaticEgress: true
  # For NEW NLB stacks only (omit for ALBs and existing NLBs):
  # nlbSecurityGroups: true
```

| Flag | Opt-in behavior |
| --- | --- |
| `leastPrivilegeRoles` | Creates a separate `<cluster>-task-role`. The existing execution role gets image-pull/logging permissions and access to this stack's secret ARNs. The runtime role gets ECS Exec channels, mounted EFS filesystem access, and explicit `awsRoles` actions. Both honor `permissionsBoundary`. |
| `restrictTaskIngress` | Limits tasks to the ingress container and health-check ports from the load balancer group; moves the ALB to `-lb-sg` and EFS mount targets to `-efs-sg`, allowing NFS from tasks only. |
| `nlbSecurityGroups` | Attaches `-lb-sg` to an NLB. AWS replaces an existing NLB created without security groups when this is enabled; target groups, listeners and DNS may also change. Use for new NLB stacks. |
| `enableHTTPS` | For an ALB with a domain, requests and validates ACM, adds HTTPS on 443 and redirects HTTP on 80 to HTTPS. The single AWSX HTTP listener retains its `<load-balancer-name>-0` identity. NLB behavior is unchanged. |
| `disablePublicIPWithStaticEgress` | Sets `assignPublicIp: false` only when `staticEgressIP: true` supplies private subnets and NAT. Otherwise public IPs stay enabled, including existing static-egress stacks without this flag. |

With `leastPrivilegeRoles`, workloads requiring runtime Secrets Manager, ECR,
CloudWatch, logs or SSM APIs must explicitly request those actions through
`cloudExtras.awsRoles`. Enabling the flag on an existing shared-role stack can
narrow permissions before its tasks finish rolling; plan that migration. With
the flag omitted, the original broad policy is retained throughout deployment.

With `restrictTaskIngress`, `cloudExtras.securityGroup.ingress` restricts the
load balancer listeners. Explicit address-family lists close the other family
unless listed; empty lists deny ingress. `allowOnlyCloudflare` resolves published
Cloudflare ranges during provisioning. An NLB without `nlbSecurityGroups` keeps
its existing attachment behavior; restricted tasks trust NLB subnet CIDRs on
app/health ports (client IP preservation must remain disabled). Frontend CIDR
and Cloudflare allowlists cannot filter NLB clients in this combination because
the NLB has no group; use `nlbSecurityGroups` on a new NLB to enforce them.
Hosts in those subnets can also reach those ports. Without `restrictTaskIngress`, the original
custom security group processing and shared ALB/task/EFS group remain intact.

With `enableHTTPS`, the registrar must control the domain and support CNAME
records. The validation CNAME is DNS-only; keep it for renewal. The current
registrar interface requires a resolved string record name/type, so ACM's
validation record is created in `ApplyT`; registering it before that requires a
core registrar API change. The validation waiter depends on its returned output.
The HTTP redirect preserves host, path and query and TLS uses
`ELBSecurityPolicy-TLS13-1-2-2021-06`. Cloudflare must use **Full (strict)** when
enabling this flag; Flexible SSL would redirect in a loop. When omitted, no ACM
resources, validation records, HTTPS listener or redirect are introduced.

## Per-container ECS secrets

For `ecs-fargate` cloud-compose stacks, set `config.cloudExtras.containerSecrets`
in the consuming stack's `client.yaml`. Keys are compose service names from
`config.runs`; values are allowlists of **secret environment variable names**:

```yaml
config:
  runs: [gateway, identity, profiles]
  cloudExtras:
    containerSecrets:
      gateway: []
      identity: [MONGO_URI, SIGNING_KEY_PEM, MAIL_URL]
      profiles: [MONGO_URI, PROFILES_SERVICE_KEY]
  secrets:
    MONGO_URI: ${resource:mongodb.uri}
    SIGNING_KEY_PEM: ${secret:signing-key}
    MAIL_URL: ${secret:mail-url}
    PROFILES_SERVICE_KEY: ${secret:profiles-service-key}
```

An omitted `containerSecrets` block or an empty map keeps existing behavior.
When the map is configured, an omitted service entry receives every available
stack and resource/context secret. A present service entry restricts injection to its
listed names; `[]` injects none. List every service, including the
gateway, to scope the whole task. Duplicate names do not duplicate injection.
Use an explicit `[]` for an empty list: SC's RPC transport omits YAML `null`
map entries, which would leave the service with the legacy default.

Names can refer to `config.secrets` or secret env variables supplied by compute
resources (for example a resource's `MONGO_URI`). Unknown containers are rejected
during conversion and checked again by the plugin for older cores. Unknown secret
names, including ordinary env names, are rejected before the cluster creates
resources, once resource/context env variables are available. Errors identify
names without revealing secret values.

Each secret is still created once in Secrets Manager, with the existing names,
values, stack-over-context precedence, and ECS `valueFrom` ARN references. The
allowlist filters ECS secret injection only. Plain compose, stack and context env
keep their existing behavior, and a secret excluded from a container cannot fall
back to that container's compose/stack env entry of the same name. Keep secret
values in `config.secrets` or resource outputs; this does not add SC
`${secret:...}` interpolation to compose `environment` or compose file mounts.

This uses the raw `stackConfig.cloudExtras` transport restored in PR #5, so a
core whose linked AWS converter predates `containerSecrets` can still pass the
setting to an updated plugin. No compose edit is required. The existing
`EcsFargateContainer.Secrets` value map is not repurposed as an allowlist.
For a nonempty `containerSecrets` map, the plugin also reads secret compute env
variables from core's provisioning request. The legacy plugin ignored that
request context; stacks without allowlists and ordinary context env retain
their previous behavior. Resource-only names require a core that sends
`ProvisionRequest.compute_env_vars` (as the current core does).

Containers in one task still share its network namespace and task IAM role.
This setting limits injected process environments; it does not create separate
IAM identities. With the legacy shared execution/task role, workloads can still
read task secrets through AWS APIs. Combine with `leastPrivilegeRoles` and avoid
granting the runtime role secret-read actions when that access is unnecessary.

## Lambda concurrency (`reservedConcurrency`, `provisionedConcurrency`)

Two opt-in knobs on `cloudExtras` cap or pre-warm an `aws-lambda` function.
Both default **unset** — an existing stack sees no resource change until an
operator declares one.

```yaml
# .sc/stacks/<service>/client.yaml
stacks:
  staging:
    type: single-image
    parent: <org>/<parent>
    config:
      image:
        dockerfile: Dockerfile
      cloudExtras:
        # Cap this function at 10 simultaneous executions (AWS default:
        # shares the account-wide pool). No ongoing cost.
        reservedConcurrency: 10

        # Keep 2 warm containers permanently alive to eliminate cold
        # starts. Bills per container-GB-second even when idle.
        provisionedConcurrency: 2
```

| Knob | Purpose | Cost | When to use |
| --- | --- | --- | --- |
| `reservedConcurrency` | Caps simultaneous executions. 0 disables the function (AWS refuses every invocation — deliberate kill-switch); ≥1 is a hard cap; unset = AWS unreserved (shares the account-wide pool). | **None** — scheduler hint only. | Protect downstream services from a stampede, or bound this function's share of the account-wide 1000-concurrent default. The go-embedb 2026-11-23 AWS smoke hit `reservedConcurrency=10` under a 50-RPS load and the overflow landed in the Function URL queue — a sizing choice, not a bug. |
| `provisionedConcurrency` | Keeps N warm containers permanently alive. Requires a versioned alias; the plugin publishes the function version, creates `lambda.Alias` named `live` and `lambda.ProvisionedConcurrencyConfig`, and re-targets the Function URL / API Gateway integration at the alias. | **Ongoing** — AWS bills ~$0.015/GB-hour even when idle (so a 128 MB function kept at 2 warm ≈ $5.50/month). | Predictable baseline load where cold-start p99 is the user-visible pain. For bursty traffic reach for provisioning only after reservedConcurrency confirms the ceiling matches demand. |

**Interaction.** When both are set, `reservedConcurrency` must be **≥**
`provisionedConcurrency` — AWS requires the reserved pool to accommodate
the warm fleet. The plugin does not enforce this at parse time; AWS
validates it when the ProvisionedConcurrencyConfig is created and the
deploy fails loudly, naming both values.

**Alias lifecycle.** `provisionedConcurrency` creates a Lambda alias
named `live` pinned to each deploy's just-published version
(`lambda.Function.Publish: true`). The Function URL's `Qualifier`, the
API Gateway integration's `IntegrationUri`, and every `lambda.Permission`
for both routing modes take the alias — so warm containers serve public
traffic and the resource policy applies to the versioned target the URL /
APIGW actually calls. Removing `provisionedConcurrency` on a later deploy
drops the alias, PCC and Qualifier in one update; the Function URL
re-binds to `$LATEST` and existing deployments go back to the pre-knob
shape.

**Validation ranges** (parse-time, before Pulumi contacts AWS):

| Value | `reservedConcurrency` | `provisionedConcurrency` |
| --- | --- | --- |
| **unset** | AWS unreserved (default) | no alias, no PCC (default) |
| `0` | disable function (kill-switch) | **rejected** — use unset to turn it off |
| `≥1` | hard cap | N warm containers |
| negative | **rejected** | **rejected** |

Both fields travel in the raw `stackConfig.cloudExtras` block, so this
needs only the plugin release — no SC core change.

## ECS rolling-update percentages

By default an `ecs-fargate` service deploys with `minimumHealthyPercent: 100`
and `maximumPercent: 200`: ECS starts the new task before stopping the old one.
A single-task service that holds an exclusive lock on shared storage (for
example a database whose datadir is on EFS) cannot run two tasks at once, so
the new task fails and the rollout never finishes. Set
`config.cloudExtras.rollingUpdate` in the stack's `client.yaml` to stop the old
task first:

```yaml
config:
  cloudExtras:
    rollingUpdate:
      minHealthyPercent: 0   # 0-100, default 100
      maxPercent: 100        # 100-200, default 200
```

An omitted block or field keeps its default, so existing stacks see no change to
their `deploymentConfiguration`. An explicit `0` is honoured. `maxPercent` must
be greater than `minHealthyPercent` (100/100, including `maxPercent: 100` with
the default minimum, is rejected because the deployment could never progress).
Invalid values fail conversion, and the plugin checks again before creating
resources. With `0`/`100` the service is unavailable between the old task
stopping and the new one passing health checks.

Like `containerSecrets`, this travels in the raw `stackConfig.cloudExtras`
block, so it needs only this plugin release, not a new SC core.

## SES SMTP credentials (`aws-ses-smtp-user`)

Declared in a parent stack's `server.yaml`, `aws-ses-smtp-user` creates:

- an IAM user dedicated to SES sending;
- an inline policy allowing only `ses:SendRawEmail` (the one action the SES
  SMTP interface uses) on the listed SES identities, plus the configuration
  set if one is given, optionally restricted by a `ses:FromAddress`
  `StringLike` condition;
- an access key, whose secret is converted into the SES SMTP password
  (SigV4, region-specific).

It does **not** manage SES identities, DKIM or DNS: verify the domain and get
production access out of band first.

```yaml
# .sc/stacks/<parent>/server.yaml
plugins:
  aws:
    source:
      type: github-release
      repository: simple-container-com/sc-plugin-aws
      version: <a release that includes aws-ses-smtp-user>

resources:
  resources:
    prod:
      resources:
        mautic-ses:
          type: aws-ses-smtp-user
          config:
            credentials: "${auth:aws}"
            account: "${auth:aws.projectId}"
            region: eu-central-1         # SES region; defaults to the credentials' region
            identities:                  # verified domains / addresses, or full identity ARNs
              - innmind.com
            # configurationSet: mautic   # optional; also allowed in the policy
            # fromAddresses:             # optional ses:FromAddress allowlist
            #   - "*@innmind.com"
```

| Config | Required | Meaning |
| --- | --- | --- |
| `identities` | yes | SES identities the user may send as. A bare name becomes `arn:aws:ses:<region>:<account>:identity/<name>`; values starting with `arn:` are used as-is. Wildcards (`*`, `?`) are rejected: IAM would treat them as patterns matching every (including future) identity. |
| `region` | no | SES region of the SMTP endpoint and password. Defaults to the region of the `${auth:...}` credentials. Must be a region with an [SES SMTP endpoint](https://docs.aws.amazon.com/general/latest/gr/ses.html#ses_smtp_endpoints) (e.g. not `af-south-1`, `il-central-1`, `eu-south-1`); otherwise provisioning fails before any IAM resource is created. |
| `account` | no | Account ID for the identity ARNs. Defaults to the credentials' account, else `sts:GetCallerIdentity`. |
| `configurationSet` | no | Configuration set name; added to the policy resources (SES authorizes a send that uses a configuration set against both the identity and the configuration set ARN) and exposed as `configuration-set`. Letters, digits, `-` and `_` only (no wildcards). For a set created by [`aws-ses-configuration-set`](#ses-configuration-set-with-sns-events-aws-ses-configuration-set) this is its full name, `<name>--<env>`. |
| `fromAddresses` | no | `ses:FromAddress` patterns (`StringLike`, wildcards allowed). |
| `apiAccess` | no | Default `false`. When `true`, the policy also allows `ses:SendEmail` (the SES v2 API) on the same resources and under the same `ses:FromAddress` condition, plus `ses:GetAccount` on `*` in a separate statement (it supports no resource scoping); the access key pair is exported as `access-key` / `secret-key`. |
| `name` | no | Base name of the IAM resources (defaults to the resource name). |

The resource name (or `name`) must use only lowercase letters, digits and
hyphens. SC derives env var names by upper-casing and mapping `-`, `_` and
camelCase onto `_`, so `mail-a` and `mail_a` would otherwise share
`SMTP_MAIL_A__<ENV>_*`, and SC silently keeps only the first value.

The parent stack exports `<name>--<env>-ses-smtp-username`,
`-ses-smtp-password` (**secret** in Pulumi state), `-ses-smtp-host`
(`email-smtp.<region>.amazonaws.com`), `-ses-smtp-port` (`587`, STARTTLS),
`-ses-region` and `-ses-iam-user`, plus `-ses-api-access-key` and
`-ses-api-secret-key` (**secret**) with `apiAccess`. When `region` matches the provider's
region the password is the provider's `aws.iam.AccessKey.sesSmtpPasswordV4`;
otherwise the plugin derives it for `region` with the same documented
algorithm.

A consuming stack reads them through `uses:` exactly like an `s3-bucket`:

```yaml
# .sc/stacks/mautic-innmind/client.yaml
stacks:
  prod:
    type: cloud-compose
    parent: alphamind-co/alphamind-co
    config:
      uses: [mautic-ses]
      env:
        MAUTIC_MAILER_HOST: ${resource:mautic-ses.smtp-host}
        MAUTIC_MAILER_PORT: ${resource:mautic-ses.smtp-port}
      secrets:
        MAUTIC_MAILER_USER: ${resource:mautic-ses.smtp-user}
        MAUTIC_MAILER_PASSWORD: ${resource:mautic-ses.smtp-password}
```

`${resource:<name>.…}` keys: `smtp-user`, `smtp-password`, `smtp-host`,
`smtp-port`, `region`, `configuration-set` when configured, and
`access-key` / `secret-key` with `apiAccess`. Put
`smtp-user` / `smtp-password` / `access-key` / `secret-key` under
`secrets:`, not `env:`: SC resolves the
placeholder in either section, and only `secrets:` stores the value as a
secret. The processor also injects `SMTP_<NAME>_HOST` / `_PORT` / `_USER` /
`_PASSWORD` and `SES_<NAME>_REGION` (plus `SES_<NAME>_ACCESS_KEY` /
`_SECRET_KEY` with `apiAccess`), where `<NAME>` is the env-suffixed
resource name (`MAUTIC_SES__PROD`); `_USER`, `_PASSWORD`, `_ACCESS_KEY` and
`_SECRET_KEY` are injected as secrets. There are no unscoped `SMTP_HOST` / `SMTP_PASSWORD` / `SES_REGION`
vars, so a client using two SES resources never gets credentials from an
arbitrary one: map the ones you need explicitly with `${resource:…}`.

Only `uses:` is supported. Listing the resource under `dependencies:` fails
with an explicit error, as for `aws-rds-postgres` / `aws-rds-mysql`.

SC core discovers the type from this plugin's `Schema`, so no core change is
needed, but the parent stack must pin `plugins.aws` to a release that has it:
SC's auto-injection only recognises its built-in list of AWS types and
reports `unknown type "aws-ses-smtp-user"` without an explicit `plugins.aws`
block.

The access key is created once and is not rotated automatically. Rotating it
means replacing the `…-ses-smtp-access-key` resource in the parent stack and
then redeploying every consumer.

## SES configuration set with SNS events (`aws-ses-configuration-set`)

Declared in a parent stack's `server.yaml`, `aws-ses-configuration-set`
creates, in the SES region:

- an SES v2 configuration set named `<name>--<env>`, where `<name>` is the
  resource name or its `name` override (e.g. `mautic-ses-events--prod`);
- an SNS topic, with a topic policy that lets only `ses.amazonaws.com`
  `sns:Publish`, and only with `AWS:SourceAccount` = this account and
  `AWS:SourceArn` = `arn:aws:ses:<region>:<account>:configuration-set/<name>--<env>`;
- an enabled event destination on the configuration set publishing the
  configured `events` to the topic;
- an `https` subscription per `httpsEndpoints` entry, created with
  `endpointAutoConfirms: true` and a 5-minute confirmation timeout: the
  endpoint must confirm the subscription itself (fetch the `SubscribeURL`
  of the `SubscriptionConfirmation` SNS POSTs), or provisioning fails.

Pair it with an `aws-ses-smtp-user` whose `configurationSet` is the
configuration set's full name. The name is static and deterministic, so the
SMTP user references it as a plain string:

```yaml
# .sc/stacks/<parent>/server.yaml
resources:
  resources:
    prod:
      resources:
        mautic-ses-events:
          type: aws-ses-configuration-set
          config:
            credentials: "${auth:aws}"
            account: "${auth:aws.projectId}"
            region: eu-central-1
            # events: [BOUNCE, COMPLAINT]     # default
            httpsEndpoints:
              - https://mautic.alphamind.co/mailer/callback
        mautic-ses:
          type: aws-ses-smtp-user
          config:
            credentials: "${auth:aws}"
            account: "${auth:aws.projectId}"
            region: eu-central-1
            identities: [innmind.com]
            fromAddresses: ["*@innmind.com"]
            configurationSet: mautic-ses-events--prod   # <resource name>--<env> of the set above
            apiAccess: true
```

| Config | Required | Meaning |
| --- | --- | --- |
| `region` | no | SES region of the configuration set and SNS topic. Defaults to the region of the `${auth:...}` credentials; a different region gets its own provider. Same allowlist as `aws-ses-smtp-user` (regions with an SES SMTP endpoint), checked before anything is created. |
| `account` | no | Account ID used in the topic policy conditions. Defaults to the credentials' account, else `sts:GetCallerIdentity`. |
| `name` | no | Base name (defaults to the resource name). The configuration set is `<name>--<env>`, at most 64 characters. Lowercase letters, digits and hyphens, as for `aws-ses-smtp-user`. |
| `events` | no | SES event types to publish. Default `[BOUNCE, COMPLAINT]`. Any of `SEND`, `REJECT`, `BOUNCE`, `COMPLAINT`, `DELIVERY`, `OPEN`, `CLICK`, `RENDERING_FAILURE`, `DELIVERY_DELAY`, `SUBSCRIPTION` (upper case, no duplicates). |
| `httpsEndpoints` | no | `https://` URLs subscribed to the topic. May be empty. |

The parent stack exports `<name>--<env>-ses-configuration-set`,
`-ses-events-topic-arn` and `-ses-configuration-set-region`. A consuming
stack reads them through `uses:`:

```yaml
# .sc/stacks/mautic-innmind/client.yaml
stacks:
  prod:
    type: cloud-compose
    parent: alphamind-co/alphamind-co
    config:
      uses: [mautic-ses, mautic-ses-events]
      env:
        MAUTIC_SES_REGION: ${resource:mautic-ses-events.region}
        MAUTIC_SES_SNS_TOPIC_ARN: ${resource:mautic-ses-events.sns-topic-arn}
        MAUTIC_SES_CONFIGURATION_SET: ${resource:mautic-ses-events.configuration-set}
      secrets:
        MAUTIC_SES_ACCESS_KEY: ${resource:mautic-ses.access-key}
        MAUTIC_SES_SECRET_KEY: ${resource:mautic-ses.secret-key}
```

`${resource:<name>.…}` keys: `configuration-set`, `sns-topic-arn`, `region`.
The processor also injects `SES_<NAME>_CONFIGURATION_SET`,
`SES_<NAME>_SNS_TOPIC_ARN` and `SES_<NAME>_REGION` (none secret). Only
`uses:` is supported, as for `aws-ses-smtp-user`. Don't give an
`aws-ses-smtp-user` and an `aws-ses-configuration-set` the same `name`:
both would inject `SES_<NAME>_REGION`.

An endpoint that verifies the SNS topic (e.g. the Mautic Amazon SES plugin,
DSN `mautic+ses+api://KEY:SECRET@default?region=…&sns_topic_arn=…`) can only
confirm its subscription once it knows the topic ARN. Deploy in two steps:

1. Provision the parent with `httpsEndpoints` empty (or omitted), then
   deploy the consumer so it has the topic ARN and is ready to confirm.
2. Add the endpoint to `httpsEndpoints` and provision the parent again; the
   subscription is confirmed by the endpoint within the timeout.

The topic is not encrypted with KMS: SES cannot publish to a topic encrypted
with the AWS-managed `alias/aws/sns` key.

## CloudTrail trail (`aws-cloudtrail-trail`)

Declared in a parent stack's `server.yaml`, `aws-cloudtrail-trail` creates a
CloudTrail trail in the provider's region and a dedicated log bucket for it:

- the bucket `<trail>-logs-<account>`, private (all four public-access-block
  flags on, `BucketOwnerEnforced` ownership), encrypted with SSE-S3 (or
  SSE-KMS with `kmsKeyArn`), with a lifecycle rule expiring log files after
  `logBucket.retentionDays`;
- a bucket policy allowing only `cloudtrail.amazonaws.com`, and only for
  this trail (`aws:SourceArn` = the trail ARN), to `s3:GetBucketAcl` on the
  bucket and `s3:PutObject` on `AWSLogs/<account>/*` with
  `s3:x-amz-acl = bucket-owner-full-control`; plus a deny of any non-TLS
  request;
- the trail, created after the bucket policy, recording events through
  advanced event selectors: management events per
  `managementEvents.readWriteType`, and one selector per `s3DataEvents`
  entry (`eventCategory = Data`, `resources.type = AWS::S3::Object`,
  `resources.ARN` starting with `arn:aws:s3:::<bucket>/`, plus a
  `readOnly` filter unless `All`).

```yaml
# .sc/stacks/<parent>/server.yaml
plugins:
  aws:
    source:
      type: github-release
      repository: simple-container-com/sc-plugin-aws
      version: <a release that includes aws-cloudtrail-trail>

resources:
  resources:
    prod:
      resources:
        account-trail:
          type: aws-cloudtrail-trail
          config:
            credentials: "${auth:aws}"
            account: "${auth:aws.projectId}"
            # name: account-trail            # default: <resource>-<env>, e.g. account-trail-prod
            # multiRegion: true              # default
            # includeGlobalServiceEvents: true
            # enableLogFileValidation: true
            managementEvents:
              readWriteType: All             # All (default) | WriteOnly | None
            s3DataEvents:                    # object-level events of these buckets
              - bucket: blog-media--prod
                readWriteType: All           # All (default) | ReadOnly | WriteOnly
              - bucket: blog-backups--prod
                readWriteType: WriteOnly
            logBucket:
              retentionDays: 365             # default
            # kmsKeyArn: arn:aws:kms:eu-central-1:123456789012:key/...
```

| Config | Default | Meaning |
| --- | --- | --- |
| `name` | `<resource>-<env>` | Trail name (3-128 letters, digits, `.`, `_`, `-`, no two separators in a row). SC's `--` env separator is collapsed to `-` in the default. |
| `multiRegion` | `true` | Record events from every region. |
| `includeGlobalServiceEvents` | `true` | Record IAM / STS / CloudFront events. |
| `enableLogFileValidation` | `true` | Write signed digest files (pairs with `aws-cloudtrail-security-alerts`' `trailName` pre-flight). |
| `managementEvents.readWriteType` | `All` | `All`, `WriteOnly` or `None`. `None` requires at least one `s3DataEvents` entry. |
| `s3DataEvents[].bucket` | | Bucket **name** (not ARN) whose object-level events are recorded. Data events are billed per event. |
| `s3DataEvents[].readWriteType` | `All` | `All`, `ReadOnly` or `WriteOnly`. |
| `logBucket.retentionDays` | `365` | Days before log files expire. |
| `kmsKeyArn` | | KMS key for the trail's log files and the bucket's default encryption. The key policy must already allow `cloudtrail.amazonaws.com` to use it; SC does not manage the key. |

The parent stack exports `<resource>--<env>-trail-arn`, `-trail-name` and
`-trail-log-bucket-name`. There is no compute processor: nothing consumes a
trail through `uses:`. The bucket name embeds the account ID, so the trail
name plus `-logs-<account>` must fit in 63 characters.

Declare one trail per account (it is multi-region by default); a second
multi-region trail records, and bills, every management event twice.

## S3 bucket access key rotation (`accessKeyVersion`)

An `s3-bucket` creates an IAM user with one access key, exported to
consumers as `S3_*` env vars and `${resource:<name>.access-key}` /
`${resource:<name>.secret-key}`. To rotate that key (e.g. after a leak),
set `accessKeyVersion`:

```yaml
# .sc/stacks/<parent>/server.yaml
resources:
  resources:
    prod:
      resources:
        blog-media:
          type: s3-bucket
          config:
            credentials: "${auth:aws}"
            account: "${auth:aws.projectId}"
            accessKeyVersion: 2   # was unset (= 1); bump by one per rotation
```

`accessKeyVersion` unset, `0` or `1` keeps the original key (Pulumi
resource `<name>--<env>-access-key`), so existing stacks see no change on
upgrade. `N >= 2` names it `<name>--<env>-access-key-v<N>`; changing the
number makes the next provision **create the new key and delete the old one
in the same update** (IAM allows two keys per user). The export names do not
change, so consumers pick up the new key on their next deploy.

Rotation procedure:

1. Bump `accessKeyVersion` (e.g. unset → `2`, `2` → `3`) and provision the
   parent stack. The old key stops working as soon as this finishes.
2. Redeploy every stack that consumes the bucket (`uses: [<name>]`), so it
   receives the new key.

Between the two steps consumers still hold the deleted key: uploads, and any
backup job that runs in that window, fail with `InvalidAccessKeyId`. Run
step 2 right after step 1, and re-run or check backups scheduled in between.

## S3 bucket prefix-scoped writers (`writers`)

The bucket user of an `s3-bucket` holds `s3:*` on the whole bucket. To give
a service a credential that can only write its own objects, declare a
writer:

```yaml
# .sc/stacks/<parent>/server.yaml
        logos:
          type: s3-bucket
          config:
            credentials: "${auth:aws}"
            account: "${auth:aws.projectId}"
            writers:
              - name: app-images
                actions: ["s3:PutObject", "s3:DeleteObject"]
                prefixes: [profiles/, accounts/]
```

Each writer gets its own IAM user `<bucket>-writer-<name>`, an inline policy
with one statement allowing exactly `actions` on
`arn:aws:s3:::<bucket>/<prefix>*` for each prefix, and an access key. Nothing
else: no `s3:ListBucket`, no bucket-level action, no object outside the
prefixes. The bucket policy is unchanged, so its HTTPS-only deny applies to
writers too.

| Field | Rule |
| --- | --- |
| `name` | Lowercase letters, digits, hyphens; unique per bucket. `<bucket>-writer-<name>` must fit IAM's 64-character user name with Pulumi's 8-character suffix. |
| `actions` | One or more of `s3:PutObject`, `s3:DeleteObject`, `s3:GetObject`. |
| `prefixes` | One or more key prefixes ending in `/`, with no leading `/` and no `*`, `?` or `$`. |

An invalid writer fails the provision before any resource is created.

The parent exports `<bucket>-writer-<name>-access-key-name` and
`-access-key-secret` (secret). A consuming stack (`uses: [<bucket>]`) reads
them only through placeholders, `${resource:<bucket>.<name>-access-key}`
and `${resource:<bucket>.<name>-secret-key}`; writer keys are never added to
the `S3_*` env vars, so a writer key reaches only the containers a stack
explicitly gives it (with `cloudExtras.containerSecrets`, only those
listed).

Order matters: provision the parent with the writer first. A consumer whose
parent has no writer exports yet fails its deploy rather than starting
without the key.
