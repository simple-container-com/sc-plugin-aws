// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"context"
	"encoding/json"
	"fmt"
	awsProvider "github.com/pulumi/pulumi-aws/sdk/v6/go/aws"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	sdk "github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/samber/lo"
	"github.com/simple-container-com/api/pkg/api"
	"github.com/simple-container-com/api/pkg/api/logger"
	pApi "github.com/simple-container-com/api/pkg/clouds/pulumi/api"
	clouds "github.com/simple-container-com/sc-plugin-aws/api"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type compatibilityMocks struct {
	mu     sync.Mutex
	inputs map[string]resource.PropertyMap
}

func (m *compatibilityMocks) Call(a sdk.MockCallArgs) (resource.PropertyMap, error) {
	out := a.Args.Copy()
	if a.Token == "aws:index/getAvailabilityZones:getAvailabilityZones" {
		out["names"] = resource.NewArrayProperty([]resource.PropertyValue{resource.NewStringProperty("eu-west-1a")})
	}
	return out, nil
}
func (m *compatibilityMocks) NewResource(a sdk.MockResourceArgs) (string, resource.PropertyMap, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	in := a.Inputs.Copy()
	// origin/main already changes this timestamp on every deployment.
	if tags, ok := in["tags"]; ok && tags.IsObject() {
		v := tags.ObjectValue().Copy()
		delete(v, "deployTime")
		in["tags"] = resource.NewObjectProperty(v)
	}
	m.inputs[a.TypeToken+"/"+a.Name] = in
	out := a.Inputs.Copy()
	if a.TypeToken == "aws:acm/certificate:Certificate" {
		out["domainValidationOptions"] = resource.NewArrayProperty([]resource.PropertyValue{resource.NewObjectProperty(resource.NewPropertyMapFromMap(map[string]any{
			"domainName": "app.example.com", "resourceRecordName": "_token.app.example.com.", "resourceRecordType": "CNAME", "resourceRecordValue": "_token.acm-validations.aws.",
		}))})
	}

	out["arn"] = resource.NewStringProperty("arn:aws:test:eu-west-1:123456789012:" + a.Name)
	if _, ok := out["name"]; !ok {
		out["name"] = resource.NewStringProperty(a.Name)
	}
	out["dnsName"] = resource.NewStringProperty("lb.example.net")
	out["cidrBlock"] = resource.NewStringProperty("172.31.0.0/20")
	for key, typ := range map[string]string{"loadBalancer": "aws:lb/loadBalancer:LoadBalancer", "defaultTargetGroup": "aws:lb/targetGroup:TargetGroup", "service": "aws:ecs/service:Service"} {
		urn := resource.URN("urn:pulumi:stack::project::" + typ + "::" + a.Name + "-" + key)
		out[resource.PropertyKey(key)] = resource.NewResourceReferenceProperty(resource.ResourceReference{URN: urn, ID: resource.NewStringProperty(a.Name + "-" + key)})
	}
	return a.Name, out, nil
}

type ecsBuilder func(*sdk.Context, api.Stack, pApi.ProvisionParams, api.StackParams, *clouds.EcsFargateInput, *EcsFargateOutput) error

func renderEcsGraph(t *testing.T, builder ecsBuilder, input *clouds.EcsFargateInput) map[string]resource.PropertyMap {
	t.Helper()
	graph, _ := renderEcsGraphWithLog(t, builder, input)
	return graph
}

// renderEcsGraphWithLog also returns everything the builder logged at WARN, so
// a test can assert on an operator-facing warning and not just on the graph.
func renderEcsGraphWithLog(t *testing.T, builder ecsBuilder, input *clouds.EcsFargateInput) (map[string]resource.PropertyMap, []string) {
	t.Helper()
	log := &recordingLogger{Logger: logger.New()}
	mocks := &compatibilityMocks{inputs: map[string]resource.PropertyMap{}}
	err := sdk.RunErr(func(ctx *sdk.Context) error {
		// Stand in for provider-created AWSX children so resource references resolve.
		for name, typ := range map[string]string{
			"app-prod-alb-loadBalancer":       "aws:lb/loadBalancer:LoadBalancer",
			"app-prod-alb-defaultTargetGroup": "aws:lb/targetGroup:TargetGroup",
			"app-prod-service-service":        "aws:ecs/service:Service",
		} {
			if err := ctx.RegisterResource(typ, name, sdk.Map{}, &sdk.CustomResourceState{}); err != nil {
				return err
			}
		}
		provider, err := awsProvider.NewProvider(ctx, "aws", nil)
		if err != nil {
			return err
		}
		return builder(ctx, api.Stack{Name: "app"}, pApi.ProvisionParams{Provider: provider, Log: log, Registrar: &ecsTLSRegistrar{}, ComputeContext: pApi.NewComputeContextCollector(ctx.Context(), log, "app", "prod")}, api.StackParams{Environment: "prod"}, input, &EcsFargateOutput{Images: []*ECRImage{{Container: input.IngressContainer, ImageName: sdk.String("example/app:v1").ToStringOutput(), DeployImageRef: sdk.String("example/app@sha256:abc").ToStringOutput()}}})
	}, sdk.WithMocks("project", "stack", mocks))
	if err != nil {
		t.Fatal(err)
	}
	return mocks.inputs, log.warnings()
}

// recordingLogger keeps the real logger's behaviour (the graph tests rely on
// nothing about it) and additionally records the WARN lines.
type recordingLogger struct {
	logger.Logger
	mu    sync.Mutex
	warns []string
}

func (l *recordingLogger) Warn(ctx context.Context, format string, a ...any) {
	l.mu.Lock()
	l.warns = append(l.warns, fmt.Sprintf(format, a...))
	l.mu.Unlock()
	l.Logger.Warn(ctx, format, a...)
}

func (l *recordingLogger) warnings() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.warns...)
}

func compatibilityInput(extras *clouds.CloudExtras, domain string, static bool) *clouds.EcsFargateInput {
	return &clouds.EcsFargateInput{Domain: domain, CloudExtras: extras,
		StackConfig:      &api.StackConfigCompose{StaticEgressIP: &static},
		Secrets:          map[string]string{"API_TOKEN": "test-secret"},
		IngressContainer: clouds.EcsFargateContainer{Name: "app", Port: 8080},
		Volumes:          []clouds.EcsFargateVolume{{Name: "data"}}}
}

// ecsCircuitBreakerKey is the one service property the opt-in deployment
// rollback adds on top of origin/main's graph. It must be ABSENT by default —
// requireNoEcsCircuitBreaker checks that — and present in exactly this shape
// when a stack opts in, which normaliseEcsCircuitBreaker asserts before
// normalising it away so the byte-for-byte diff against origin/main stays as
// strict as it was.
const ecsCircuitBreakerKey = "deploymentCircuitBreaker"

// requireNoEcsCircuitBreaker fails if any rendered service carries the circuit
// breaker. A graph that silently grows the property would change what a failed
// deploy reports on every existing stack without anyone opting in.
func requireNoEcsCircuitBreaker(t *testing.T, got map[string]resource.PropertyMap) {
	t.Helper()
	var services int
	for key, props := range got {
		if !strings.HasPrefix(key, "awsx:ecs:FargateService/") {
			continue
		}
		services++
		if _, ok := props[ecsCircuitBreakerKey]; ok {
			t.Fatalf("%s carries %s without the stack opting in — every existing service would be updated on its next deploy", key, ecsCircuitBreakerKey)
		}
	}
	if services != 1 {
		t.Fatalf("expected one FargateService, got %d", services)
	}
}

func normaliseEcsCircuitBreaker(t *testing.T, want, got map[string]resource.PropertyMap) {
	t.Helper()
	var services int
	for key, props := range got {
		if !strings.HasPrefix(key, "awsx:ecs:FargateService/") {
			continue
		}
		services++
		cb, ok := props[ecsCircuitBreakerKey]
		if !ok || !cb.IsObject() {
			t.Fatalf("%s has no deployment circuit breaker: a failed deploy would not roll back", key)
		}
		if !cb.ObjectValue()["enable"].BoolValue() || !cb.ObjectValue()["rollback"].BoolValue() {
			t.Fatalf("%s circuit breaker is not enabled with rollback: %v", key, cb)
		}
		if _, ok := want[key][ecsCircuitBreakerKey]; ok {
			t.Fatalf("origin/main already sets %s — this normalisation now hides a real diff", ecsCircuitBreakerKey)
		}
		delete(props, ecsCircuitBreakerKey)
	}
	if services != 1 {
		t.Fatalf("expected one FargateService, got %d", services)
	}
}

func TestEcsUnchangedConfigMatchesOriginMain(t *testing.T) {
	cidrs := []string{"203.0.113.0/24"}
	for _, extras := range []*clouds.CloudExtras{nil, {}, {LoadBalancerType: clouds.LoadBalancerTypeNlb}, {AwsRoles: []string{"s3:GetObject"}, SecurityGroup: &clouds.SecurityGroup{Ingress: &clouds.SecurityGroupRule{CidrBlocks: &cidrs}}}} {
		for _, domain := range []string{"", "app.example.com"} {
			for _, static := range []bool{false, true} {
				label, _ := json.Marshal(extras)
				t.Run(fmt.Sprintf("%s/domain=%s/static=%t", label, domain, static), func(t *testing.T) {
					want := renderEcsGraph(t, originMainEcsFargateCluster, compatibilityInput(extras, domain, static))
					got := renderEcsGraph(t, createEcsFargateCluster, compatibilityInput(extras, domain, static))
					requireNoEcsCircuitBreaker(t, got)
					if !reflect.DeepEqual(want, got) {
						w, _ := json.MarshalIndent(want, "", "  ")
						g, _ := json.MarshalIndent(got, "", "  ")
						t.Fatalf("default graph differs from origin/main\nwant %s\ngot %s", w, g)
					}
				})
			}
		}
	}
}

// cloudExtras.rollingUpdate changes only the service deployment percentages.
func TestEcsRollingUpdateOnlyChangesDeploymentPercents(t *testing.T) {
	zero, hundred := 0, 100
	extras := &clouds.CloudExtras{RollingUpdate: &clouds.EcsRollingUpdate{MinHealthyPercent: &zero, MaxPercent: &hundred}}
	want := renderEcsGraph(t, originMainEcsFargateCluster, compatibilityInput(nil, "app.example.com", false))
	got := renderEcsGraph(t, createEcsFargateCluster, compatibilityInput(extras, "app.example.com", false))
	requireNoEcsCircuitBreaker(t, got)
	var services int
	for key, props := range got {
		if !strings.HasPrefix(key, "awsx:ecs:FargateService/") {
			continue
		}
		services++
		if props["deploymentMinimumHealthyPercent"].NumberValue() != 0 || props["deploymentMaximumPercent"].NumberValue() != 100 {
			t.Fatalf("rolling update not applied: min=%v max=%v", props["deploymentMinimumHealthyPercent"], props["deploymentMaximumPercent"])
		}
		if want[key]["deploymentMinimumHealthyPercent"].NumberValue() != 100 || want[key]["deploymentMaximumPercent"].NumberValue() != 200 {
			t.Fatal("origin/main defaults are not 100/200")
		}
		props["deploymentMinimumHealthyPercent"] = want[key]["deploymentMinimumHealthyPercent"]
		props["deploymentMaximumPercent"] = want[key]["deploymentMaximumPercent"]
	}
	if services != 1 {
		t.Fatalf("expected one FargateService, got %d", services)
	}
	if !reflect.DeepEqual(want, got) {
		w, _ := json.MarshalIndent(want, "", "  ")
		g, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("rolling update changed more than deployment percents\nwant %s\ngot %s", w, g)
	}
}

// Opt-in only: no spelling of "I did not ask" may produce the circuit breaker.
// The breaker changes what a FAILED deploy reports, and with the pinned
// provider it changes it for the worse (api.DefaultDeploymentRollback has the
// source references), so a stack must say `rollback: true` to get it.
func TestEcsRollbackIsOffByDefault(t *testing.T) {
	for _, extras := range []*clouds.CloudExtras{nil, {}, {RollingUpdate: &clouds.EcsRollingUpdate{}}, {RollingUpdate: &clouds.EcsRollingUpdate{Rollback: lo.ToPtr(false)}}} {
		label, _ := json.Marshal(extras)
		t.Run(string(label), func(t *testing.T) {
			requireNoEcsCircuitBreaker(t, renderEcsGraph(t, createEcsFargateCluster, compatibilityInput(extras, "app.example.com", false)))
		})
	}
}

// `rollback: true` must add the circuit breaker — enabled AND rolling back,
// since `enable` alone only STOPS a failing deployment without putting the
// previous task definition back — and must change nothing else, so the opt-in
// graph is origin/main's graph plus exactly that one property.
func TestEcsRollbackOptInAddsOnlyTheCircuitBreaker(t *testing.T) {
	extras := &clouds.CloudExtras{RollingUpdate: &clouds.EcsRollingUpdate{Rollback: lo.ToPtr(true)}}
	want := renderEcsGraph(t, originMainEcsFargateCluster, compatibilityInput(nil, "app.example.com", false))
	got := renderEcsGraph(t, createEcsFargateCluster, compatibilityInput(extras, "app.example.com", false))
	normaliseEcsCircuitBreaker(t, want, got)
	if !reflect.DeepEqual(want, got) {
		w, _ := json.MarshalIndent(want, "", "  ")
		g, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("rollback opt-in changed more than the circuit breaker\nwant %s\ngot %s", w, g)
	}
}

// A stack that opts in has to be told, on every deploy, that the pinned
// provider reports a rolled-back deployment as a successful one — otherwise the
// caveat lives only in a source comment nobody reads while watching a pipeline
// go green. A stack that did NOT opt in must not see the warning at all.
func TestEcsRollbackOptInWarnsGreenIsNotProof(t *testing.T) {
	for _, tc := range []struct {
		name   string
		extras *clouds.CloudExtras
		warn   bool
	}{
		{name: "opted in", extras: &clouds.CloudExtras{RollingUpdate: &clouds.EcsRollingUpdate{Rollback: lo.ToPtr(true)}}, warn: true},
		{name: "default", warn: false},
		{name: "explicitly off", extras: &clouds.CloudExtras{RollingUpdate: &clouds.EcsRollingUpdate{Rollback: lo.ToPtr(false)}}, warn: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, warns := renderEcsGraphWithLog(t, createEcsFargateCluster, compatibilityInput(tc.extras, "app.example.com", false))
			var got int
			for _, w := range warns {
				if strings.Contains(w, "SUCCESSFUL deploy") {
					got++
				}
			}
			if tc.warn && got == 0 {
				t.Fatalf("no circuit breaker caveat warning; warnings were %q", warns)
			}
			if !tc.warn && got > 0 {
				t.Fatalf("unexpected circuit breaker caveat warning: %q", warns)
			}
		})
	}
}

// minimumHealthyPercent 0 is legal and sometimes necessary, but it means the
// service is fully down mid-deploy. It has been found set on services that did
// not need it, so the deploy has to say so out loud.
func TestEcsWarnsOnZeroMinimumHealthyPercent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		extras *clouds.CloudExtras
		warn   bool
	}{
		{name: "defaults do not warn", warn: false},
		{name: "50/200 does not warn", extras: &clouds.CloudExtras{RollingUpdate: &clouds.EcsRollingUpdate{MinHealthyPercent: lo.ToPtr(50)}}, warn: false},
		{name: "0/100 warns", extras: &clouds.CloudExtras{RollingUpdate: &clouds.EcsRollingUpdate{MinHealthyPercent: lo.ToPtr(0), MaxPercent: lo.ToPtr(100)}}, warn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, warns := renderEcsGraphWithLog(t, createEcsFargateCluster, compatibilityInput(tc.extras, "app.example.com", false))
			var got int
			for _, w := range warns {
				if strings.Contains(w, "minimumHealthyPercent 0") {
					got++
				}
			}
			if tc.warn && got == 0 {
				t.Fatalf("no minimumHealthyPercent warning; warnings were %q", warns)
			}
			if !tc.warn && got > 0 {
				t.Fatalf("unexpected minimumHealthyPercent warning: %q", warns)
			}
		})
	}
}

func TestEcsHardeningIsIndependentOptIn(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		extras                     clouds.CloudExtras
		role, network, nlb, public bool
	}{
		{name: "roles", extras: clouds.CloudExtras{LeastPrivilegeRoles: true}, role: true, public: true},
		{name: "task ingress", extras: clouds.CloudExtras{RestrictTaskIngress: true}, network: true, public: true},
		{name: "nlb", extras: clouds.CloudExtras{LoadBalancerType: clouds.LoadBalancerTypeNlb, NlbSecurityGroups: true}, nlb: true, public: true},
		{name: "private egress", extras: clouds.CloudExtras{DisablePublicIPWithStaticEgress: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			graph := renderEcsGraph(t, createEcsFargateCluster, compatibilityInput(&tc.extras, "app.example.com", true))
			_, role := graph["aws:iam/role:Role/app-prod-task-role"]
			_, efs := graph["aws:ec2/securityGroup:SecurityGroup/app-prod-efs-sg"]
			if role != tc.role || efs != tc.network {
				t.Fatalf("unexpected role/network hardening: role=%t efs=%t", role, efs)
			}
			for key, props := range graph {
				if strings.Contains(key, "certificate") || strings.Contains(key, "-https") {
					t.Fatalf("unrequested TLS resource %s", key)
				}
				if strings.HasPrefix(key, "awsx:ecs:FargateService/") {
					if props["networkConfiguration"].ObjectValue()["assignPublicIp"].BoolValue() != tc.public {
						t.Fatal("public IP changed without opt in")
					}
					roles := props["taskDefinitionArgs"].ObjectValue()
					equal := reflect.DeepEqual(roles["executionRole"], roles["taskRole"])
					if equal == tc.role {
						t.Fatal("runtime role split does not match opt in")
					}
				}
				if strings.HasPrefix(key, "aws:lb/loadBalancer:LoadBalancer/app-prod-nlb") {
					_, hasSG := props["securityGroups"]
					if hasSG != tc.nlb {
						t.Fatal("NLB security groups do not match opt in")
					}
				}
			}
		})
	}
}

func TestEcsHTTPSRequiresExplicitOptIn(t *testing.T) {
	graph := renderEcsGraph(t, createEcsFargateCluster, compatibilityInput(&clouds.CloudExtras{EnableHTTPS: true}, "app.example.com", false))
	for _, key := range []string{"aws:acm/certificate:Certificate/app-prod-certificate", "aws:acm/certificateValidation:CertificateValidation/app-prod-certificate-validation", "aws:lb/listener:Listener/app-prod-https"} {
		if _, ok := graph[key]; !ok {
			t.Fatalf("opted-in TLS resource missing: %s", key)
		}
	}
	alb := graph["awsx:lb:ApplicationLoadBalancer/app-prod-alb"]
	listener := alb["listener"].ObjectValue()
	if listener["port"].NumberValue() != 80 || listener["protocol"].StringValue() != "HTTP" {
		t.Fatal("existing HTTP listener port/protocol changed")
	}
	if _, ok := alb["listeners"]; ok {
		t.Fatal("HTTP listener moved to a different AWSX identity")
	}
	if listener["defaultActions"].ArrayValue()[0].ObjectValue()["type"].StringValue() != "redirect" {
		t.Fatal("opted-in redirect missing")
	}
}
