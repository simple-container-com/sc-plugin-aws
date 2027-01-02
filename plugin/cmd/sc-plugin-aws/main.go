// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

// sc-plugin-aws is the Simple Container plugin for AWS, extracted from
// `pkg/clouds/{aws,pulumi/aws}` per Phase 3+ of
// forge/docs/design/2026-10-24/sc-plugin-architecture/
// 07-plugin-first-for-new-clouds.md §8.
//
// # Shipped scope (v1)
//
//   - AWS Pulumi provider (`aws:index/provider:Provider`).
//   - Resources: `s3-bucket`, `ecr-repository`, `aws-rds-postgres`,
//     `aws-rds-mysql`, `aws-cloudtrail-security-alerts`, `aws-cloudtrail-trail`,
//     `aws-ses-smtp-user`, `aws-ses-configuration-set`.
//   - Templates: `ecs-fargate`, `aws-lambda`, `aws-static-website`.
//   - State backend: `s3-bucket` (via the `aws-token` auth block).
//   - Pulumi stack-secrets provider: `aws-kms` (KMS key resource +
//     provider wiring).
//   - ComputeProcessors for `s3-bucket`, `aws-rds-postgres`,
//     `aws-rds-mysql`, `aws-ses-smtp-user`, `aws-ses-configuration-set`.
//     The RDS pair reads the parent-stack
//     endpoint/port/root creds and emits `<PREFIX>_HOST / _PORT /
//     _USER / _PASSWORD / _URI / _DB` env vars + resource tpl
//     extensions. S3 emits bucket name + arn + region.
//     `aws-ses-smtp-user` emits SMTP host / port / user / password +
//     region (+ API access key pair with `apiAccess`).
//     `aws-ses-configuration-set` emits configuration set name, SNS
//     topic ARN + region.
//   - PreDestroy is a scaffolding stub — no in-tree AWS code consumed
//     the pre-destroy hook today.
//
// # Separate: `cloud-helpers` Lambda
//
// The CloudWatch alert + health-event handler binary ships in
// `cmd/cloud-helpers/` of this repo and imports
// `plugin/internal/helpers` only (no pulumi-aws). Keeping those two
// binaries co-located means operators can bump the Lambda handler and
// the SC-core-facing config decoder in a single release.
//
// # Not yet shipped
//
//   - PeerInvoke exposure of `LookupSubnetsInAccount` +
//     `NewVpcInAccount` so sc-plugin-mongodb v2 can broker a
//     SecurityGroup + VpcEndpoint for PrivateLink. Blocked on the
//     `SCCore.PeerInvoke` callback RPC — only the plugin-side
//     `BrokerAware` scaffold has shipped (api #509).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	hclog "github.com/hashicorp/go-hclog"
	hplugin "github.com/hashicorp/go-plugin"
	"github.com/pkg/errors"
	sdk "github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/simple-container-com/api/pkg/api"
	"github.com/simple-container-com/api/pkg/api/logger"
	"github.com/simple-container-com/api/pkg/clouds/compose"
	pApi "github.com/simple-container-com/api/pkg/clouds/pulumi/api"
	scPlugin "github.com/simple-container-com/api/pkg/plugin"
	scpluginv1 "github.com/simple-container-com/api/pkg/plugin/proto/v1"
	"github.com/simple-container-com/api/pkg/plugin/runtime"

	awsApi "github.com/simple-container-com/sc-plugin-aws/api"
	awsInternal "github.com/simple-container-com/sc-plugin-aws/plugin/internal"
)

type awsPlugin struct {
	scpluginv1.UnimplementedSCCloudPluginServer

	mu       sync.Mutex
	progress *scPlugin.Publisher
	// broker is captured in SetBroker (the BrokerAware opt-in from
	// api #509). PeerClient uses it to dial SC core's SCCore endpoint
	// for PeerInvoke — our one way to reach the registrar plugin
	// (cloudflare) that owns DNS for an AWS-provisioned Lambda / ECS /
	// static-site domain.
	broker *hplugin.GRPCBroker

	// newContext replaces pulumiContextFromHeader's runtime.NewContext in
	// tests (a mocked Pulumi context instead of a live monitor). nil in
	// production.
	newContext func(context.Context, *scpluginv1.RequestHeader) (*runtime.Context, error)
}

// version is stamped by the release workflow via
// `go build -ldflags "-X main.version=${VERSION}"` (release.yml:85).
// The default `"dev"` is what a local `make build` or a test run sees.
//
// Historically this field did not exist and the PluginVersion below was
// the literal `"aws-0.0.1"` — so a provision log said nothing about which
// plugin binary was actually loaded, and the aws plugin pin bumps had no
// log-level verification. Live-caught 2026-11-23 on the forge#1975 pin
// bump: the `vaws-0.0.1` pre-engine load line could not confirm which
// aws plugin was running. The Go linker silently ignores a `-X` whose
// symbol doesn't exist, so the ldflag was landing on nothing. See
// sc-component-backup#38 for the fleet-wide context.
var version = "dev"

// SetBroker implements scPlugin.BrokerAware. hashicorp/go-plugin hands
// the broker to the plugin at GRPCServer time; scPlugin.scCloudPlugin
// forwards it here so handlers can later call NewPeerClient.
func (p *awsPlugin) SetBroker(b *hplugin.GRPCBroker) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.broker = b
}

func (p *awsPlugin) Schema(_ context.Context, _ *scpluginv1.SchemaRequest) (*scpluginv1.SchemaResponse, error) {
	return &scpluginv1.SchemaResponse{
		PluginVersion: "aws-" + version,
		ProviderTypes: []string{awsApi.ProviderType},
		ResourceTypes: []string{
			awsApi.ResourceTypeS3Bucket,
			awsApi.ResourceTypeEcrRepository,
			awsApi.ResourceTypeRdsPostgres,
			awsApi.ResourceTypeRdsMysql,
			awsApi.ResourceTypeCloudTrailSecurityAlerts,
			awsApi.ResourceTypeCloudTrailTrail,
			awsApi.ResourceTypeSesSmtpUser,
			awsApi.ResourceTypeSesConfigurationSet,
			awsApi.TemplateTypeEcsFargate,
			awsApi.TemplateTypeAwsLambda,
			awsApi.TemplateTypeStaticWebsite,
			awsApi.SecretsProviderTypeAwsKms,
		},
		ComputeProcessorTypes: []string{
			awsApi.ResourceTypeS3Bucket,
			awsApi.ResourceTypeRdsPostgres,
			awsApi.ResourceTypeRdsMysql,
			awsApi.ResourceTypeSesSmtpUser,
			awsApi.ResourceTypeSesConfigurationSet,
		},
		StateStoreTypes: []string{
			awsApi.StateStorageTypeS3Bucket,
		},
		SecretsProviderTypes: []string{
			awsApi.SecretsProviderTypeAwsKms,
		},
		// SupportsComponent — slice 1a.1 of sc-components-platform (api #601,
		// design §#19 path (b)). This plugin's aws-lambda ProvisionFunc reads
		// `input.ComponentRaw` and overlays the component's `image` / `env` /
		// `ingress.hostname` / `signingKey` onto its typed StackConfigSingleImage
		// before building the Lambda. Without this opt-in, api core refuses
		// Component dispatch into aws-lambda at parse time (prevents the
		// silent-fall-through failure mode the first component-dispatch smoke
		// against lambda hit).
		//
		// ecs-fargate is NOT in this list yet — adding it needs the same
		// overlay in plugin/internal/ecs_fargate.go. Follow-up slice.
		SupportsComponent: []string{
			awsApi.TemplateTypeAwsLambda,
		},
		PulumiPlugins: []*scpluginv1.PulumiPluginRequirement{
			// pulumi-aws is the big one (~75 MB in the module cache).
			// Pin against api/go.mod — bumping either side without the
			// other replaces every AWS provider instance, which forces
			// a replace cascade across every stack this plugin serves.
			{Package: "aws", Version: "6.83.4"},
			{Package: "awsx", Version: "2.22.0"},
			{Package: "command", Version: "1.2.1"},
			{Package: "docker", Version: "4.11.2"},
			{Package: "random", Version: "4.19.0"},
		},
		SafeToReplaceTypes: []string{
			// ECS Task Definitions are revision-based: the Pulumi provider
			// publishes revision N+1 on every `containerDefinitions`/`family`
			// change, AWS retains revision N until no running task uses it,
			// and the parent FargateService re-references the new ARN on
			// the same deploy — additive, not destruction. Live-caught on
			// forge-baas run 42077847984 the moment api 2026.11.19 landed
			// in the fleet: SC core's S4 destructive-replace guard flagged
			// every ECS deploy. Immediate unblock shipped as an in-tree
			// allowlist in api #556; the plugin now owns the advertisement
			// per api #557.
			"aws:ecs/taskDefinition:TaskDefinition",
		},
		ConfigRegeneratedTypes: []string{
			// SecretVersion carries a `secretString` that pulumi-aws marks
			// ForceNew — any content change is an OpReplace. SC derives
			// the value exclusively from `cfg.Secrets[...]` placeholders
			// or a sibling plugin's `AddSecretEnvVariableIfNotExist`
			// output on every apply (operators cannot stash arbitrary
			// payloads through this path; see sc-plugin-aws component_raw.go
			// `secrets:` passthrough).
			//
			// Blast radius in the window between delete and create: a
			// Lambda cold start that resolves the ARN mid-apply may read
			// the previous Version's bytes. Lambda `Environment.Variables`
			// carry the ARN (not the bytes) and stay correct across the
			// replace — no function recreation needed.
			//
			// Live-caught 2026-11-17 on backup-smoke-tier4 run 44046724312:
			// sc-component-backup's ComputeProcess mints a per-consumer
			// JWT (`BACKUP_TOKEN`) with fresh iat/exp on every deploy, so
			// the secretString is replace-forcing by construction. Same
			// shape applies to every fleet stack with a `cfg.Secrets`
			// rotation. Rule-2 entry first shipped as an in-tree allowlist
			// in api #631; the plugin now owns the advertisement per api
			// #633. See
			// forge/docs/roadmap/items/sc-plugin-registerable-config-regenerated-types.md.
			"aws:secretsmanager/secretVersion:SecretVersion",
		},
	}, nil
}

// pulumiContextFromHeader opens the handler's Pulumi context via the shared
// api/pkg/plugin/runtime library (drain + harvest + local-engine fallback
// moved there). WithLocalEngineFallback is required: pulumi-aws's drivers
// call ctx.Log.* from background goroutines (resolveDeployImageRef in
// pkg/clouds/pulumi/docker/build_and_push.go when deploying a tag that
// has no immutable digest), and a nil engine turns that into a panic that
// exits status 2 → SC core's engine sees "waiting for RPCs: EOF".
func (p *awsPlugin) pulumiContextFromHeader(ctx context.Context, h *scpluginv1.RequestHeader) (*runtime.Context, error) {
	if p.newContext != nil {
		return p.newContext(ctx, h)
	}
	return runtime.NewContext(ctx, h, runtime.WithLocalEngineFallback(p.progress))
}

func (p *awsPlugin) Provider(ctx context.Context, req *scpluginv1.ProviderRequest) (resp *scpluginv1.ProviderResponse, err error) {
	rctx, err := p.pulumiContextFromHeader(ctx, req.GetHeader())
	if err != nil {
		return nil, err
	}
	defer runtime.Settle(rctx, &resp, &err)
	p.progress.Info("provider", fmt.Sprintf("initialising aws provider for %q", req.GetProviderResourceName()))

	cfg := &awsApi.AccountConfig{}
	if err := decodeInputsAs(req.GetInputs(), cfg); err != nil {
		return nil, errors.Wrap(err, "decode AccountConfig from Provider inputs")
	}

	input := api.ResourceInput{
		Descriptor: &api.ResourceDescriptor{
			Type:   awsApi.ProviderType,
			Name:   req.GetProviderResourceName(),
			Config: api.Config{Config: cfg},
		},
		StackParams: &api.StackParams{
			StackName:   req.GetHeader().GetStackName(),
			Environment: req.GetHeader().GetEnvironment(),
		},
	}
	out, err := awsInternal.Provider(rctx.Pulumi, api.Stack{Name: req.GetHeader().GetStackName()}, input, pApi.ProvisionParams{Log: logger.New(), ComputeContext: &runtime.Collector{}})
	if err != nil {
		p.progress.Error("provider", err.Error())
		return nil, err
	}
	urn := waitForRef(out.Ref)
	p.progress.Info("provider", fmt.Sprintf("provider ready (urn=%s)", urn))
	return &scpluginv1.ProviderResponse{ProviderUrn: urn}, nil
}

// provisionFunc is the shared signature across every AWS driver.
type provisionFunc func(*sdk.Context, api.Stack, api.ResourceInput, pApi.ProvisionParams) (*api.ResourceOutput, error)

var provisionDispatch = map[string]provisionFunc{
	awsApi.ResourceTypeS3Bucket:                 awsInternal.S3Bucket,
	awsApi.ResourceTypeEcrRepository:            awsInternal.EcrRepository,
	awsApi.ResourceTypeRdsPostgres:              awsInternal.RdsPostgres,
	awsApi.ResourceTypeRdsMysql:                 awsInternal.RdsMysql,
	awsApi.ResourceTypeCloudTrailSecurityAlerts: awsInternal.CloudTrailSecurityAlerts,
	awsApi.ResourceTypeCloudTrailTrail:          awsInternal.CloudTrailTrail,
	awsApi.ResourceTypeSesSmtpUser:              awsInternal.SesSmtpUser,
	awsApi.ResourceTypeSesConfigurationSet:      awsInternal.SesConfigurationSet,
	awsApi.TemplateTypeEcsFargate:               awsInternal.EcsFargate,
	awsApi.TemplateTypeAwsLambda:                awsInternal.Lambda,
	awsApi.TemplateTypeStaticWebsite:            awsInternal.StaticWebsite,
	awsApi.SecretsProviderTypeAwsKms:            awsInternal.KmsKeySecretsProvider,
}

func (p *awsPlugin) Provision(ctx context.Context, req *scpluginv1.ProvisionRequest) (resp *scpluginv1.ProvisionResponse, err error) {
	defer func() {
		if r := recover(); r != nil {
			stack := debug.Stack()
			// Log to a file too — hashicorp/go-plugin's stderr forwarding
			// doesn't always surface panics.
			_ = os.WriteFile("/tmp/sc-plugin-aws-panic.log", []byte(fmt.Sprintf("Provision panic: %v\n%s\n", r, stack)), 0o644)
			fmt.Fprintf(os.Stderr, "sc-plugin-aws Provision panic: %v\n%s\n", r, stack)
			err = fmt.Errorf("sc-plugin-aws Provision panic: %v\n%s", r, stack)
		}
	}()
	fn, ok := provisionDispatch[req.GetResourceType()]
	if !ok {
		return nil, errors.Errorf("sc-plugin-aws does not know how to provision %q", req.GetResourceType())
	}

	// The registrar bridge (PeerClient to SC core + the registrar that
	// collects peer-call failures) is torn down by a defer registered
	// BEFORE runtime.Settle's, so — defers being LIFO — it runs AFTER
	// Settle has drained every pending ApplyT. Registrar calls are
	// ApplyT continuations (registrar.go) that may still be in flight
	// when the driver returns; s3-bucket even nests them inside an
	// ApplyT on BucketDomainName. Closing the peer first cancels those
	// PeerInvokes mid-call.
	//
	// Live-caught 2026-12-08 on alphamind-co/devops base-stack provision
	// (runs 48068860440, 48067985310): `defer peer.Close()` sat below
	// `defer runtime.Settle`, so the peer closed while the s3-bucket's
	// cloudflare NewOverrideHeaderRule / NewRecord PeerInvokes were still
	// running. The cloudflare plugin logged "context canceled", the
	// WorkersRoute (sometimes the Record / WorkerScript too) never got
	// registered, the preview planned to delete them — and the run was
	// green because the ApplyT error went nowhere. See closeRegistrarBridge.
	var bridge registrarBridge
	defer p.closeRegistrarBridge(&bridge, &resp, &err)

	rctx, err := p.pulumiContextFromHeader(ctx, req.GetHeader())
	if err != nil {
		return nil, err
	}
	defer runtime.Settle(rctx, &resp, &err)
	p.progress.Info("provision", fmt.Sprintf("provisioning %s %q", req.GetResourceType(), req.GetResourceName()))

	cfg, err := decodeTypedConfig(req.GetResourceType(), req.GetInputs())
	if err != nil {
		return nil, err
	}

	// `input.StackParams.StackName` must carry the PARENT CLI name
	// ("forge-notifier"), not the CHILD stack name
	// ("forge-notifier--staging"), so drivers that name resources off
	// `deployParams.StackName` — most notably `toSecretName(deployParams, …)`
	// in secrets.go, which produced `forge-notifier--staging--values----*`
	// on state — keep producing byte-identical URNs post-split. The in-tree
	// deploy path set `StackParams.StackName` to the CLI value
	// (`params.StackName`). Fall back to `Header.StackName` when the core
	// is pre-cli_stack_name (older SC without the field) — still CHILD,
	// but at least non-empty.
	cliStackName := req.GetHeader().GetCliStackName()
	if cliStackName == "" {
		cliStackName = req.GetHeader().GetStackName()
	}
	// ComponentRaw — slice 1a.1 side-channel (api #601 / v2026.11.53).
	// SC core dispatches an SC-Component resource (a resource whose owning
	// plugin advertises SupportsComponent for the chosen `deployTo:` template)
	// by routing the component's raw `.Raw` map through ProvisionRequest's
	// `component_raw` bytes field. The plugin is responsible for carrying that
	// through onto `api.ResourceInput.ComponentRaw`; the template-specific
	// ProvisionFunc (aws_lambda.go) then overlays the fields onto its typed
	// StackConfig before building the cloud resource.
	//
	// Omitting this copy was the live-caught trap on the 4th fleet smoke
	// (2026-11-12, after sc-plugin-aws#16 released): the overlay was already
	// wired inside Lambda() but input.ComponentRaw was always nil because
	// the plugin's Provision never populated it from the wire, so
	// stackConfig.Image stayed nil and buildAndPushDockerImageV2 panicked
	// on the first access. Design doc §#19 path (b) spec is explicit: the
	// JSON-encoded map arrives as bytes and the plugin unmarshals once.
	var componentRaw map[string]any
	if raw := req.GetComponentRaw(); len(raw) > 0 {
		if err := json.Unmarshal(raw, &componentRaw); err != nil {
			return nil, errors.Wrap(err, "unmarshal ProvisionRequest.component_raw JSON")
		}
	}
	input := api.ResourceInput{
		Descriptor: &api.ResourceDescriptor{
			Type:   req.GetResourceType(),
			Name:   req.GetResourceName(),
			Config: api.Config{Config: cfg},
		},
		StackParams: &api.StackParams{
			StackName:   cliStackName,
			Environment: req.GetHeader().GetEnvironment(),
			// The deploy version, off the bus header (api#640).
			//
			// This field was unset here, and it is the input to the
			// VERSION build-arg SC injects on every image:
			//
			//	version: lo.If(deployParams.Version != "", …).Else("latest")
			//
			// So every plugin-deployed image was built with
			// VERSION=latest, and any Dockerfile doing
			// `-ldflags "-X main.version=${VERSION}"` baked the literal
			// string "latest". Live-caught 2026-11-19 on forge-storage,
			// whose /healthz reported "latest" while the same run logged
			// `Deploy version: 2026.11.19-fecb8f8`. An ECR tag from June
			// (…-ecr:2026.06.02-9615b8b) shows it worked before the
			// plugin split, so this was a regression, not a gap.
			//
			// Empty against an older SC core, which is the behaviour this
			// replaces — so the fallback stays correct rather than
			// becoming a hard dependency on the core version.
			Version: req.GetHeader().GetDeployVersion(),
		},
		ComponentRaw: componentRaw,
	}

	// Build an aws Pulumi provider INSIDE the plugin's own pctx. A
	// ProviderResource from SC core's pctx cannot cross the bus
	// (hangs silently — memory sc_plugin_provider_cannot_cross_pctx),
	// so the plugin reconstructs the provider byte-identically from
	// the AccountConfig embedded in the resource config. Same name,
	// same inputs → same URN → Pulumi reuses the existing state entry.
	//
	// Provider resource name mirrors SC core's in-tree formula at
	// pkg/clouds/pulumi/provision.go:398:
	//     <stack.Name>--<resType>--<resName>--<env>--provider
	// so the Pulumi URN matches byte-identically with the pre-plugin
	// state and avoids a replace cascade on every AWS resource.
	// Match the in-tree formula at pkg/clouds/pulumi/provision.go:398
	// EXACTLY: Descriptor.Name = <stack>--<resType>--<resName>--<env>--provider,
	// AND Environment is set so sdkAws.NewProvider's ToResName appends
	// another "--<env>" to the resource key — yielding the URN
	// "<stack>--<resType>--<resName>--<env>--provider--<env>" the
	// pre-plugin state already holds.
	providerResName := fmt.Sprintf("%s--%s--%s--%s--provider",
		req.GetHeader().GetStackName(), req.GetResourceType(), req.GetResourceName(), req.GetHeader().GetEnvironment())
	provider, perr := p.buildAwsProvider(rctx.Pulumi, cfg, req.GetHeader().GetStackName(), providerResName, req.GetHeader().GetEnvironment())
	if perr != nil {
		return nil, errors.Wrap(perr, "build aws provider inside plugin pctx")
	}

	params := pApi.ProvisionParams{
		Log:              logger.New(),
		ComputeContext:   runtime.NewProvisionCollector(req),
		Provider:         provider,
		BaseEnvVariables: map[string]string{},
	}

	// Bridge the registrar across the bus if the deploying stack has
	// one. SC core packs the registrar's plugin coordinates in the
	// request (sidecar fills them from a *pluginRegistrar it already
	// built); the AWS Lambda / static-site drivers can then call
	// params.Registrar.ProvisionDomainForEndpoint without caring that
	// cloudflare lives in another process.
	if rpn := req.GetRegistrarPluginName(); rpn != "" {
		p.mu.Lock()
		broker := p.broker
		p.mu.Unlock()
		if broker == nil {
			return nil, errors.New("registrar bridge requested but SetBroker was never called; plugin wiring is broken")
		}
		peer, perr := scPlugin.NewPeerClient(ctx, broker, req.GetHeader())
		if perr != nil {
			return nil, errors.Wrap(perr, "open PeerClient to SC core for registrar bridge")
		}
		// No `defer peer.Close()` here: the bridge defer at the top of
		// Provision closes it after runtime.Settle (see there).
		bridge.peer = peer
		bridge.registrar = newSCCoreRegistrar(peer, req.GetHeader(), rpn, req.GetRegistrarType(), req.GetRegistrarMainDomain())
		params.Registrar = bridge.registrar
	}
	out, err := fn(rctx.Pulumi, api.Stack{Name: req.GetHeader().GetStackName()}, input, params)
	if err != nil {
		p.progress.Error("provision", err.Error())
		return nil, err
	}
	urn := waitForRef(out.Ref)
	// Harvest the pctx's exports BEFORE Settle fires. runtime.HarvestExports
	// reads pctx.GetCurrentExportMap() which the driver populates inline;
	// Settle then drains pending RegisterResource goroutines so the response
	// is sent only after each export has reached the monitor. SC core
	// re-exports them onto its OWN pctx so they land in the parent stack
	// root — needed for every `uses: [forge-storage]` compute-processor
	// lookup. Needs SC core >= api v2026.10.60.
	exports, exportsErr := runtime.HarvestExports(ctx, rctx.Pulumi)
	if exportsErr != nil {
		p.progress.Warn("provision", "harvest exports: "+exportsErr.Error())
	}
	p.progress.Info("provision", fmt.Sprintf("%s %q registered (urn=%s, exports=%d)", req.GetResourceType(), req.GetResourceName(), urn, len(exports)))
	return &scpluginv1.ProvisionResponse{Urn: urn, Outputs: exports}, nil
}

// computeFunc is the shared ComputeProcessor signature.
type computeFunc func(*sdk.Context, api.Stack, api.ResourceInput, pApi.ComputeContextCollector, pApi.ProvisionParams) (*api.ResourceOutput, error)

var computeDispatch = map[string]computeFunc{
	awsApi.ResourceTypeS3Bucket:            awsInternal.S3BucketComputeProcessor,
	awsApi.ResourceTypeRdsPostgres:         awsInternal.RdsPostgresComputeProcessor,
	awsApi.ResourceTypeRdsMysql:            awsInternal.RdsMysqlComputeProcessor,
	awsApi.ResourceTypeSesSmtpUser:         awsInternal.SesSmtpUserComputeProcessor,
	awsApi.ResourceTypeSesConfigurationSet: awsInternal.SesConfigurationSetComputeProcessor,
}

func (p *awsPlugin) ComputeProcess(ctx context.Context, req *scpluginv1.ComputeProcessRequest) (resp *scpluginv1.ComputeProcessResponse, err error) {
	fn, ok := computeDispatch[req.GetResourceType()]
	if !ok {
		return nil, errors.Errorf("sc-plugin-aws does not expose a ComputeProcessor for %q", req.GetResourceType())
	}

	rctx, err := p.pulumiContextFromHeader(ctx, req.GetHeader())
	if err != nil {
		return nil, err
	}
	defer runtime.Settle(rctx, &resp, &err)
	p.progress.Info("compute-process", fmt.Sprintf("%s %q", req.GetResourceType(), req.GetResourceName()))

	parent, err := runtime.ParentInfoFromRequest(req)
	if err != nil {
		return nil, err
	}

	cfg, err := decodeTypedConfig(req.GetResourceType(), req.GetInputs())
	if err != nil {
		return nil, err
	}

	// Parent-env swap: compute processors read their parent's exports
	// (`forge-storage--staging--bucket-name`) under the parent's env, not
	// the child's. Live-caught 2026-11-01 on forge-storage isolated run
	// 41290064279. Now in the shared runtime library.
	input := runtime.ResourceInputForComputeProcess(req, parent, cfg)

	// Drain-and-marshal is enforced by runtime.RunComputeProcess. The
	// shared Collector captures ApplyT-wrapped mutations the dispatched
	// processor runs; the wrapper awaits every captured output BEFORE
	// marshalling, so the deploy cannot silently emit zero vars when
	// a processor builds its env from inside an ApplyT. This closes
	// trap 16 (sc-plugin-aws S3BucketComputeProcessor live-caught on
	// agent-native-pdf-rendering run f4355798, 2026-11-02).
	resp, _, err = runtime.RunComputeProcess(ctx, rctx, api.Stack{Name: req.GetHeader().GetStackName()}, input, pApi.ProvisionParams{
		Log:         logger.New(),
		ParentStack: parent,
	}, runtime.ComputeProcessHandler(fn))
	if err != nil {
		p.progress.Error("compute-process", err.Error())
		return nil, err
	}
	p.progress.Info("compute-process", fmt.Sprintf("emitted %d env var(s) + %d tpl extension(s)", len(resp.GetEnvVars()), len(resp.GetTplExtensions())))
	return resp, nil
}

// InitStateStore — pre-engine. SC core calls this before the Pulumi
// Automation API opens the workspace, and uses the response to:
// (a) set `PULUMI_BACKEND_URL` to the returned s3:// URL, and
// (b) `os.Setenv` every key/value in `resp.Env` into SC core's
// process (per plugin_sidecars.go makeStateStoreSidecar).
//
// Credentials live inside `cfg.Credentials.Credentials` as a resolved
// JSON blob (the `${auth:aws}` reference the parent stack expanded).
// `api.ConvertAuth` deserialises it into a populated `AccountConfig`,
// from which we lift AWS_ACCESS_KEY, AWS_SECRET_ACCESS_KEY, and
// AWS_DEFAULT_REGION for SC core's S3 client in `login.go` →
// `pulumi/backend/filestate` → `gocloud.dev/blob/s3blob`.
//
// Setting env in the plugin's own process is NOT enough — SC core
// and the plugin are separate OS processes under hashicorp/go-plugin,
// so os.Setenv does not cross the boundary (live-caught on
// forge-notifier staging redeploy 2026-10-30).
func (p *awsPlugin) InitStateStore(_ context.Context, req *scpluginv1.InitStateStoreRequest) (*scpluginv1.InitStateStoreResponse, error) {
	cfg := &awsApi.StateStorageConfig{}
	if err := decodeInputsAs(req.GetConfig(), cfg); err != nil {
		return nil, errors.Wrap(err, "decode StateStorageConfig")
	}

	var creds awsApi.AccountConfig
	if cfg.CredentialsValue() != "" {
		if err := api.ConvertAuth(cfg, &creds); err != nil {
			return nil, errors.Wrap(err, "convert aws-token credentials to AccountConfig")
		}
	}
	// The stack-level AccountConfig fields win over the auth-level ones
	// (if the operator overrides them at the state-storage block).
	if cfg.AccessKey != "" {
		creds.AccessKey = cfg.AccessKey
	}
	if cfg.SecretAccessKey != "" {
		creds.SecretAccessKey = cfg.SecretAccessKey
	}
	if cfg.Region != "" {
		creds.Region = cfg.Region
	}

	p.progress.Info("state-store", fmt.Sprintf("configuring s3-bucket backend (bucket=%q region=%q)", cfg.BucketName, creds.Region))

	env := map[string]*scpluginv1.InputValue{}
	setStr := func(k, v string) {
		if v == "" {
			return
		}
		env[k] = &scpluginv1.InputValue{Value: &scpluginv1.InputValue_StringValue{StringValue: v}}
	}
	setStr("AWS_ACCESS_KEY", creds.AccessKey)
	setStr("AWS_ACCESS_KEY_ID", creds.AccessKey)
	setStr("AWS_SECRET_ACCESS_KEY", creds.SecretAccessKey)
	setStr("AWS_DEFAULT_REGION", creds.Region)
	setStr("AWS_REGION", creds.Region)

	return &scpluginv1.InitStateStoreResponse{
		BackendUrl: cfg.StorageUrl(),
		Env:        env,
	}, nil
}

// InitSecretsProvider — pre-engine. SC core calls this before the Pulumi
// Automation API opens the workspace. Returns the awskms:// URL from the
// configured KeyName; the Pulumi stack secrets-provider rides AWS KMS
// via the ambient credential chain (same env the InitStateStore step
// set up — SC core calls InitStateStore first).
func (p *awsPlugin) InitSecretsProvider(_ context.Context, req *scpluginv1.InitSecretsProviderRequest) (*scpluginv1.InitSecretsProviderResponse, error) {
	cfg := &awsApi.SecretsProviderConfig{}
	if err := decodeInputsAs(req.GetConfig(), cfg); err != nil {
		return nil, errors.Wrap(err, "decode SecretsProviderConfig")
	}
	if cfg.KeyName == "" {
		return nil, errors.New("aws-kms secrets provider requires keyName (awskms://<key>?region=<region>)")
	}
	p.progress.Info("secrets-provider", fmt.Sprintf("configuring aws-kms (key=%q)", cfg.KeyName))
	return &scpluginv1.InitSecretsProviderResponse{ProviderUrl: cfg.KeyUrl()}, nil
}

// ConvertStackConfig is the plugin-side half of SC core's A2 path
// (plugin-types-parse-time-registration). SC core calls this once per
// deploy per client stack whose template type is plugin-owned
// (api.IsPluginOwnedType returns a binding for awsApi.TemplateType* —
// aws-lambda, ecs-fargate, aws-static-website). The handler decodes
// the parent-side TEMPLATE config + the client-side StackConfig*
// into the typed shapes the existing ToXxxConfig closures expect,
// runs the right closure, and marshals the typed Input back as an
// InputValue tree. The three structured fields SC core wraps in
// pluginPreparedInput (base_dns_zone, uses, depends_on_resources)
// come from the typed Input's DnsConfigAware/ResourceAware/
// WithDependsOnResources interface methods, which every aws Input
// already implements.
//
// This handler is the ONLY plugin-side change the A2 migration
// requires — the ToXxxConfig closures stay unchanged, their /api
// registrations stay for operators using older SC CLI versions, and
// the plugin's existing Provision RPC continues to accept the same
// typed Input shape it does today. Blast radius: additive.
func (p *awsPlugin) ConvertStackConfig(ctx context.Context, req *scpluginv1.ConvertStackConfigRequest) (*scpluginv1.ConvertStackConfigResponse, error) {
	templateType := req.GetTemplateType()
	stackName := req.GetStackName()
	stackDir := req.GetStackDir()
	p.progress.Info("convert-stack-config", fmt.Sprintf("template=%q stack=%q", templateType, stackName))

	// Template config — the plugin's typed TemplateConfig, decoded from
	// the opaque map the pre-A2 providerConfigMapping used to decode on
	// SC core's side.
	templatePlain := scPlugin.InputsToPlain(req.GetTemplateConfig())
	tplCfg := &awsApi.TemplateConfig{}
	if err := yamlRoundTrip(templatePlain, tplCfg); err != nil {
		return nil, errors.Wrapf(err, "decode template_config for %q", templateType)
	}

	// Dispatch by template type — one branch per registered converter.
	stackPlain := scPlugin.InputsToPlain(req.GetStackConfig())
	var typedInput any
	var err error
	switch templateType {
	case awsApi.TemplateTypeAwsLambda:
		stackCfg := &api.StackConfigSingleImage{}
		if err := yamlRoundTrip(stackPlain, stackCfg); err != nil {
			return nil, errors.Wrap(err, "decode StackConfigSingleImage")
		}
		typedInput, err = awsApi.ToAwsLambdaConfig(tplCfg, stackCfg)
	case awsApi.TemplateTypeEcsFargate:
		stackCfg := &api.StackConfigCompose{}
		if err := yamlRoundTrip(stackPlain, stackCfg); err != nil {
			return nil, errors.Wrap(err, "decode StackConfigCompose")
		}
		composeCfg, cerr := compose.ReadDockerCompose(ctx, stackDir, stackCfg.DockerComposeFile)
		if cerr != nil {
			return nil, errors.Wrapf(cerr, "read docker-compose from %q/%q", stackDir, stackCfg.DockerComposeFile)
		}
		typedInput, err = awsApi.ToEcsFargateConfig(tplCfg, composeCfg, stackCfg)
	case awsApi.TemplateTypeStaticWebsite:
		// StackConfigStatic.Site is a NAMED field tagged
		// `json:",inline" yaml:",inline"`. SC-core's sender json.Marshal
		// doesn't honor the inline option and emits `"Site":{...}` nested;
		// yaml.v3's inline decoder on this side would then leave Site
		// zero. Use the JSON roundtrip helper that matches the sender's
		// encoding — it decodes Site into the Go field correctly, so
		// ToStaticSiteConfig below reads a populated Domain/BaseDnsZone/
		// IndexDocument from stackCfg.Site.* and fills the top-level
		// mirrors the Provision path reads.
		stackCfg := &api.StackConfigStatic{}
		if err := jsonRoundTrip(stackPlain, stackCfg); err != nil {
			return nil, errors.Wrap(err, "decode StackConfigStatic")
		}
		typedInput, err = awsApi.ToStaticSiteConfig(tplCfg, stackDir, stackName, stackCfg)
	default:
		return nil, errors.Errorf("sc-plugin-aws does not own template type %q", templateType)
	}
	if err != nil {
		return nil, errors.Wrapf(err, "convert %q for stack %q", templateType, stackName)
	}

	resp := &scpluginv1.ConvertStackConfigResponse{
		Input: scPlugin.PlainToInputs(typedInput),
	}
	// Lift the three structured fields SC core type-asserts off downstream
	// into the response. Every aws Input implements all three (see
	// api/aws_lambda.go, api/ecs_fargate.go, api/static_website.go).
	if dca, ok := typedInput.(api.DnsConfigAware); ok {
		resp.BaseDnsZone = dca.OverriddenBaseZone()
	}
	if ra, ok := typedInput.(api.ResourceAware); ok {
		resp.Uses = ra.Uses()
	}
	if wdr, ok := typedInput.(api.WithDependsOnResources); ok {
		for _, dep := range wdr.DependsOnResources() {
			raw, jerr := json.Marshal(dep)
			if jerr != nil {
				return nil, errors.Wrap(jerr, "marshal depends-on entry")
			}
			resp.DependsOnResourcesJson = append(resp.DependsOnResourcesJson, raw)
		}
	}
	return resp, nil
}

// yamlRoundTrip decodes a plain map[string]any (what InputsToPlain
// returns from the bus's InputValue tree) into a typed struct via a
// YAML round-trip. Same shape pApi.ConvertConfig uses, lifted locally
// so this handler does not reach into pkg/api private helpers.
func yamlRoundTrip(src any, out any) error {
	b, err := yaml.Marshal(src)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(b, out)
}

// jsonRoundTrip decodes a plain map[string]any (what InputsToPlain
// returns from the bus's InputValue tree) into a typed struct via a
// JSON round-trip. Use this for structs whose nested embeds use
// `json:",inline"` on NAMED fields (e.g. api.StackConfigStatic's
// `Site StaticSiteConfig json:",inline" yaml:",inline"`) — the
// SC-core sender json.Marshals the Go value and `encoding/json`
// does NOT honor `,inline`, so the wire carries a nested
// `"Site":{...}` object keyed by the Go field name. yaml.v3's inline
// decoder on the receiver expects fields flat at the parent level
// and leaves Site zero, losing Domain/BaseDnsZone/IndexDocument.
// json.Unmarshal honors the Go field name and re-hydrates Site
// correctly. Live-caught 2026-11-09 on landing's forge-landing--staging
// deploy (aws-static-website): empty Domain → s3.NewBucket(ctx,"",...)
// → "resource name argument cannot be empty".
func jsonRoundTrip(src any, out any) error {
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func (p *awsPlugin) PreDestroy(_ context.Context, req *scpluginv1.PreDestroyRequest) (*scpluginv1.PreDestroyResponse, error) {
	p.progress.Info("pre-destroy", fmt.Sprintf("stack=%q env=%q (no pre-destroy hook configured)", req.GetHeader().GetStackName(), req.GetHeader().GetEnvironment()))
	return &scpluginv1.PreDestroyResponse{}, nil
}

func (p *awsPlugin) LogStream(_ *scpluginv1.LogStreamRequest, stream scpluginv1.SCCloudPlugin_LogStreamServer) error {
	ctx := stream.Context()
	for {
		batch, ok := p.progress.Drain()
		if !ok {
			return nil
		}
		for _, ev := range batch {
			if err := stream.Send(ev); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

// buildAwsProvider constructs an aws Pulumi provider inside the
// plugin's own pctx, byte-identical by URN to the one SC core
// registered via the Provider RPC. The provider CANNOT cross RPC
// boundaries (memory sc_plugin_provider_cannot_cross_pctx), so each
// Provision call rebuilds it from the AccountConfig embedded in the
// resource config. The provider name mirrors
// `input.ToResName(req.ProviderResourceName)` SC core uses — the
// convention is `<provider-type>--<env>` for the registered provider.
func (p *awsPlugin) buildAwsProvider(pctx *sdk.Context, cfg any, stackName, providerResName, environment string) (sdk.ProviderResource, error) {
	authCfg, ok := cfg.(api.AuthConfig)
	if !ok {
		return nil, errors.Errorf("decoded config (%T) does not implement api.AuthConfig — cannot derive AWS credentials", cfg)
	}
	var accountCfg awsApi.AccountConfig
	if authCfg.CredentialsValue() != "" {
		if err := api.ConvertAuth(authCfg, &accountCfg); err != nil {
			return nil, errors.Wrap(err, "convert aws-token credentials to AccountConfig")
		}
	}
	providerInput := api.ResourceInput{
		Descriptor: &api.ResourceDescriptor{
			Type:   awsApi.ProviderType,
			Name:   providerResName,
			Config: api.Config{Config: &accountCfg},
		},
		StackParams: &api.StackParams{
			StackName:   stackName,
			Environment: environment,
		},
	}
	out, err := awsInternal.Provider(pctx, api.Stack{Name: stackName}, providerInput, pApi.ProvisionParams{Log: logger.New(), ComputeContext: &runtime.Collector{}})
	if err != nil {
		return nil, err
	}
	if pr, ok := out.Ref.(sdk.ProviderResource); ok {
		return pr, nil
	}
	return nil, errors.Errorf("awsInternal.Provider returned a non-ProviderResource ref (%T)", out.Ref)
}

// decodeTypedConfig picks the correct config shape per resource type.
// Mirrors pulumi/aws/init.go's dispatch — the config decoder used by
// `aws.RegisterProviderConfig` picks the right type on the config
// side, but ComputeProcess/Provision in-plugin need the Go-typed
// struct, so we re-dispatch here.
func decodeTypedConfig(resourceType string, inputs map[string]*scpluginv1.InputValue) (any, error) {
	switch resourceType {
	case awsApi.ResourceTypeS3Bucket:
		cfg := &awsApi.S3Bucket{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	case awsApi.ResourceTypeEcrRepository:
		cfg := &awsApi.EcrRepository{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	case awsApi.ResourceTypeRdsPostgres:
		cfg := &awsApi.PostgresConfig{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	case awsApi.ResourceTypeRdsMysql:
		cfg := &awsApi.MysqlConfig{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	case awsApi.ResourceTypeCloudTrailSecurityAlerts:
		cfg := &awsApi.CloudTrailSecurityAlertsConfig{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	case awsApi.ResourceTypeCloudTrailTrail:
		cfg := &awsApi.CloudTrailTrailConfig{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	case awsApi.ResourceTypeSesSmtpUser:
		cfg := &awsApi.SesSmtpUser{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	case awsApi.ResourceTypeSesConfigurationSet:
		cfg := &awsApi.SesConfigurationSet{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	case awsApi.TemplateTypeEcsFargate:
		// SC core runs ToEcsFargateConfig server-side; the Inputs
		// map SC-core sends is the serialised *EcsFargateInput. The
		// in-tree driver type-asserts `input.Descriptor.Config.Config`
		// as `*EcsFargateInput`, so decode into that same shape.
		//
		// Decode with encoding/json, not yaml: every producer of these
		// Inputs (SC core's serializeConfigToInputs and this plugin's own
		// ConvertStackConfig via scPlugin.PlainToInputs) json.Marshals the
		// typed struct, so the keys are JSON names. yaml.v3 is
		// case-sensitive and falls back to lowercased Go field names for
		// untagged fields, so a field JSON emits as "ContainerPath"
		// silently decoded to its zero value (mount points arrived with
		// SourceVolume "" -> ECS "Unknown volume ''").
		cfg := &awsApi.EcsFargateInput{}
		if err := decodeJSONInputsAs(inputs, cfg); err != nil {
			return cfg, err
		}
		// Core's linked AWS /api can predate this plugin: its compose
		// converter drops unknown fields from the typed CloudExtras, but
		// preserves the original block in StackConfig. Decode that block
		// with our current schema, retaining top-level fields absent from
		// the client block and honoring explicit false values.
		if cfg.StackConfig != nil && cfg.StackConfig.CloudExtras != nil {
			if cfg.CloudExtras == nil {
				cfg.CloudExtras = &awsApi.CloudExtras{}
			}
			if err := rejectUnknownFields[awsApi.CloudExtras]("cloudExtras", *cfg.StackConfig.CloudExtras); err != nil {
				return cfg, err
			}
			if _, err := api.ConvertDescriptor(cfg.StackConfig.CloudExtras, cfg.CloudExtras); err != nil {
				return cfg, errors.Wrap(err, "failed to convert ECS stackConfig.cloudExtras")
			}
		}
		return cfg, nil
	case awsApi.TemplateTypeAwsLambda:
		cfg := &awsApi.LambdaInput{}
		return cfg, decodeInputsAs(inputs, cfg)
	case awsApi.TemplateTypeStaticWebsite:
		cfg := &awsApi.StaticSiteInput{}
		return cfg, decodeInputsAs(inputs, cfg)
	case awsApi.SecretsProviderTypeAwsKms:
		cfg := &awsApi.SecretsProviderConfig{}
		return cfg, decodeInputsStrictAs(resourceType, inputs, cfg)
	default:
		return nil, errors.Errorf("sc-plugin-aws has no config decoder for %q", resourceType)
	}
}

// pluginEnvelopeKeys are the keys SC core merges into EVERY plugin config's
// Inputs map on top of the operator's own YAML (api.PluginFieldConfig's typed
// slots, see its MarshalJSON). No plugin config struct declares them, so the
// unknown-field check has to ignore them rather than report them as typos.
// `credentials` is in the list even though AccountConfig does declare it:
// ignoring a key can only make the check more permissive, never break a
// deploy, and not every config on this path embeds AccountConfig.
var pluginEnvelopeKeys = []string{"type", "url", "projectId", "provision", "credentials"}

// rejectUnknownFields fails when `raw` carries a key that T does not declare.
//
// Why: `accessKeyVersion` has been
// silently dropped by a plugin version that predated the field, so the S3
// access key the operator believed they had rotated was never rotated — and
// nothing said so. Every silent drop on an operator-authored config is a
// setting that looks applied and is not, which is strictly worse than a
// deploy that stops and names the key.
//
// It VALIDATES only: the caller still decodes with the lenient path, so a
// bug here can reject a deploy but can never change what a deploy applies.
func rejectUnknownFields[T any](what string, raw any) error {
	plain, ok := raw.(map[string]any)
	if !ok {
		// Not a mapping (nil, or a scalar from a malformed descriptor) — there
		// are no keys to check, and the real decode reports the shape error.
		return nil
	}
	pruned := make(map[string]any, len(plain))
	for k, v := range plain {
		pruned[k] = v
	}
	for _, k := range pluginEnvelopeKeys {
		delete(pruned, k)
	}
	b, err := yaml.Marshal(pruned)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var probe T
	err = dec.Decode(&probe)
	if err == nil || errors.Is(err, io.EOF) {
		return nil
	}
	unknown := unknownFieldErrors(err)
	if len(unknown) == 0 {
		// A shape error (`cannot unmarshal !!str into bool`), not a typo'd key.
		// Leave it to the real decode, whose message is about the actual
		// problem — reporting it here as an unknown field misnames the fault.
		return nil
	}
	return errors.Errorf("%s: sc-plugin-aws does not know %s. Fix the typo, or upgrade the plugin if the field was added in a newer version — it would otherwise be ignored and the setting silently not applied",
		what, strings.Join(unknown, "; "))
}

// unknownFieldErrors picks the "field X not found in type Y" lines out of a
// yaml.TypeError, discarding the shape errors KnownFields(true) reports
// alongside them. Returns nil when the error carries no unknown field at all.
func unknownFieldErrors(err error) []string {
	var typeErr *yaml.TypeError
	if !errors.As(err, &typeErr) {
		return nil
	}
	var out []string
	for _, e := range typeErr.Errors {
		if strings.Contains(e, "not found in type") {
			out = append(out, e)
		}
	}
	return out
}

// decodeInputsStrictAs is decodeInputsAs plus the unknown-field check, for
// configs the OPERATOR authors by hand (server.yaml resources, the aws-kms
// secrets provider). Core-serialised template inputs deliberately stay on the
// lenient decodeInputsAs: core's linked AWS /api can predate this plugin (see
// the ecs-fargate branch above), and failing those would break every deploy on
// any version skew rather than catching a typo.
func decodeInputsStrictAs[T any](resourceType string, inputs map[string]*scpluginv1.InputValue, out *T) error {
	plain := make(map[string]any, len(inputs))
	for k, v := range inputs {
		plain[k] = unwrapInputValue(v)
	}
	if err := rejectUnknownFields[T](resourceType, plain); err != nil {
		return err
	}
	return decodeInputsAs(inputs, out)
}

// decodeInputsAs lifts the plugin bus's input map into a typed struct
// via YAML round-trip. Same pattern sc-plugin-mongodb /
// sc-plugin-cloudru / sc-plugin-yandex use. Nested shapes (e.g.
// AccountConfig inside TemplateConfig, SecretsBundle inside
// CloudExtras) survive IF the SC-core sidecar serialised them as
// nested maps. Known gap tracked in [07] §8.
func decodeInputsAs[T any](inputs map[string]*scpluginv1.InputValue, out *T) error {
	plain := make(map[string]any, len(inputs))
	for k, v := range inputs {
		plain[k] = unwrapInputValue(v)
	}
	b, err := yaml.Marshal(plain)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(b, out)
}

// decodeJSONInputsAs is decodeInputsAs's JSON twin, for inputs whose
// producer is known to json.Marshal a typed struct (see the
// ecs-fargate branch of decodeTypedConfig). JSON decoding is the exact
// inverse of that encoding: it matches keys on the json tags
// (case-insensitively), so it cannot drop a field the encoder emitted.
// It is deliberately not used for the generic resource / provider /
// state-store configs, which can reach core as untyped maps parsed from
// YAML, where yaml's scalar coercion (e.g. an unquoted numeric account
// ID into a string field) is relied on and JSON would reject it.
func decodeJSONInputsAs[T any](inputs map[string]*scpluginv1.InputValue, out *T) error {
	plain := make(map[string]any, len(inputs))
	for k, v := range inputs {
		plain[k] = unwrapInputValue(v)
	}
	b, err := json.Marshal(plain)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// unwrapInputValue recursively flattens an InputValue tree back into
// Go types the yaml round-trip can unmarshal into a typed struct.
// Scalar-only decoding (the earlier shape) dropped every nested map
// and list, so a stackConfig.image.* block arrived as a bare
// stackConfig key with no value, and the AWS Lambda driver panicked
// dereferencing `*ContainerImage`. Live-caught against forge-notifier
// staging preview 2026-10-30.
func unwrapInputValue(v *scpluginv1.InputValue) any {
	if v == nil {
		return nil
	}
	switch x := v.GetValue().(type) {
	case *scpluginv1.InputValue_StringValue:
		return x.StringValue
	case *scpluginv1.InputValue_BoolValue:
		return x.BoolValue
	case *scpluginv1.InputValue_DoubleValue:
		return x.DoubleValue
	case *scpluginv1.InputValue_BytesValue:
		return string(x.BytesValue)
	case *scpluginv1.InputValue_MapValue:
		m := make(map[string]any, len(x.MapValue.GetFields()))
		for k, iv := range x.MapValue.GetFields() {
			m[k] = unwrapInputValue(iv)
		}
		return m
	case *scpluginv1.InputValue_ListValue:
		items := x.ListValue.GetItems()
		out := make([]any, len(items))
		for i, iv := range items {
			out[i] = unwrapInputValue(iv)
		}
		return out
	}
	return nil
}

// waitForRef blocks until a Pulumi Output in a resource ref resolves —
// same reason + same shape as sc-plugin-cloudflare/yandex/cloudru/mongodb.
func waitForRef(ref any) string {
	if ref == nil {
		return ""
	}
	switch r := ref.(type) {
	case string:
		return r
	case sdk.ProviderResource:
		ch := make(chan string, 1)
		r.URN().ApplyT(func(u sdk.URN) sdk.URN {
			select {
			case ch <- string(u):
			default:
			}
			return u
		})
		return <-ch
	case sdk.IDOutput:
		ch := make(chan string, 1)
		r.ApplyT(func(id sdk.ID) sdk.ID {
			select {
			case ch <- string(id):
			default:
			}
			return id
		})
		return <-ch
	case sdk.URNOutput:
		ch := make(chan string, 1)
		r.ApplyT(func(u sdk.URN) sdk.URN {
			select {
			case ch <- string(u):
			default:
			}
			return u
		})
		return <-ch
	default:
		return fmt.Sprintf("%v", r)
	}
}

func main() {
	// Full goroutine traces on panic so a crash points at the
	// faulting driver, not just the gRPC handler frame.
	_ = os.Setenv("GOTRACEBACK", "all")
	impl := &awsPlugin{progress: scPlugin.NewPublisher(0)}
	scPlugin.Serve(scPlugin.ServerConfig{
		Impl: impl,
		Logger: hclog.New(&hclog.LoggerOptions{
			Name:   "sc-plugin-aws",
			Level:  hclog.Warn,
			Output: os.Stderr,
		}),
	})
}

// The harvest triad (harvestPctxExports + awaitInputToPlain +
// anyToInputValue + unwrapPlain) + drainContext are now in
// api/pkg/plugin/runtime — same shape, Secret-flag-preserving. See
// forge/docs/design/2026-11-01/plugin-extraction-playbook/ for the trap
// catalogue this consolidation prevents.
