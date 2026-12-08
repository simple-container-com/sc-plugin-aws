// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package main

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	hplugin "github.com/hashicorp/go-plugin"
	"github.com/pulumi/pulumi-aws/sdk/v6/go/aws/s3"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	sdk "github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/simple-container-com/api/pkg/api"
	pApi "github.com/simple-container-com/api/pkg/clouds/pulumi/api"
	scPlugin "github.com/simple-container-com/api/pkg/plugin"
	scpluginv1 "github.com/simple-container-com/api/pkg/plugin/proto/v1"
	"github.com/simple-container-com/api/pkg/plugin/runtime"

	awsApi "github.com/simple-container-com/sc-plugin-aws/api"
)

// Regression for the 2026-12-08 base-stack provision (alphamind-co/devops
// runs 48068860440, 48067985310): Provision deferred peer.Close() AFTER
// runtime.Settle, so — defers being LIFO — the PeerClient closed before
// Settle drained the s3-bucket's registrar ApplyTs. The cloudflare
// PeerInvokes still in flight were canceled ("context canceled" in the
// cloudflare plugin), the routes they would have registered dropped out of
// the program, preview planned to delete them, and the run stayed green
// because the ApplyT error was never read.

// fakeSCCore stands in for SC core's SCCore endpoint. Each PeerInvoke takes
// delay to answer — long enough that the driver has returned and the handler
// is in its deferred teardown when the answer is due.
type fakeSCCore struct {
	scpluginv1.UnimplementedSCCoreServer
	delay time.Duration
	fail  string

	mu        sync.Mutex
	rpcs      []string
	canceled  int
	completed int
}

func (f *fakeSCCore) PeerInvoke(ctx context.Context, req *scpluginv1.PeerInvokeRequest) (*scpluginv1.PeerInvokeResponse, error) {
	f.mu.Lock()
	f.rpcs = append(f.rpcs, req.GetRpcName())
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		f.mu.Lock()
		f.canceled++
		f.mu.Unlock()
		return nil, status.FromContextError(ctx.Err()).Err()
	case <-time.After(f.delay):
	}
	f.mu.Lock()
	f.completed++
	f.mu.Unlock()
	if f.fail != "" {
		return &scpluginv1.PeerInvokeResponse{Error: f.fail}, nil
	}
	var reply proto.Message
	switch req.GetRpcName() {
	case "NewDnsRecord":
		reply = &scpluginv1.NewDnsRecordResponse{Urn: "urn:fake:record"}
	case "NewOverrideHeaderRule":
		reply = &scpluginv1.NewOverrideHeaderRuleResponse{Urn: "urn:fake:rule"}
	default:
		reply = &scpluginv1.ProvisionDomainForEndpointResponse{Urn: "urn:fake:endpoint"}
	}
	payload, err := proto.Marshal(reply)
	if err != nil {
		return nil, err
	}
	return &scpluginv1.PeerInvokeResponse{Payload: payload}, nil
}

func (f *fakeSCCore) counts() (rpcs []string, canceled, completed int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.rpcs...), f.canceled, f.completed
}

func startFakeSCCore(t *testing.T, core *fakeSCCore) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	scpluginv1.RegisterSCCoreServer(srv, core)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

type passthroughMocks struct{}

func (passthroughMocks) NewResource(args sdk.MockResourceArgs) (string, resource.PropertyMap, error) {
	out := args.Inputs.Copy()
	if args.TypeToken == "aws:s3/bucket:Bucket" {
		out["bucketDomainName"] = resource.NewStringProperty("static-bucket.s3.eu-west-1.amazonaws.com")
	}
	return args.Name + "-id", out, nil
}

func (passthroughMocks) Call(args sdk.MockCallArgs) (resource.PropertyMap, error) {
	return args.Args, nil
}

// bucketWithDomain has the shape of internal/bucket.go's static-site domain
// wiring: the registrar calls are made from inside an ApplyT on the bucket's
// BucketDomainName, and the driver returns without waiting for them. (A
// resource output, not sdk.String(...): only outputs owned by the context are
// tracked by its drain, which is what production relies on.)
func bucketWithDomain(ctx *sdk.Context, stack api.Stack, _ api.ResourceInput, params pApi.ProvisionParams) (*api.ResourceOutput, error) {
	bucket, err := s3.NewBucket(ctx, "static-bucket", &s3.BucketArgs{}, sdk.Provider(params.Provider))
	if err != nil {
		return nil, err
	}
	domainName := bucket.BucketDomainName
	_ = domainName.ApplyT(func(endpoint string) (*api.ResourceOutput, error) {
		if _, err := params.Registrar.NewOverrideHeaderRule(ctx, stack, pApi.OverrideHeaderRule{
			Name:     "static",
			FromHost: "static.example.com",
			ToHost:   domainName,
		}); err != nil {
			return nil, err
		}
		return params.Registrar.NewRecord(ctx, api.DnsRecord{
			Name:     "static.example.com",
			Type:     "CNAME",
			ValueOut: domainName,
			Proxied:  true,
		})
	}).(sdk.AnyOutput)
	return &api.ResourceOutput{Ref: "fake-bucket"}, nil
}

func provisionWithRegistrar(t *testing.T, core *fakeSCCore) (*scpluginv1.ProvisionResponse, error) {
	t.Helper()
	addr := startFakeSCCore(t, core)

	orig := provisionDispatch[awsApi.ResourceTypeS3Bucket]
	provisionDispatch[awsApi.ResourceTypeS3Bucket] = bucketWithDomain
	t.Cleanup(func() { provisionDispatch[awsApi.ResourceTypeS3Bucket] = orig })

	p := &awsPlugin{
		progress: scPlugin.NewPublisher(0),
		// Never dialled: the header's SccoreAddress takes precedence. It only
		// has to be non-nil to get past Provision's wiring check.
		broker: &hplugin.GRPCBroker{},
		newContext: func(ctx context.Context, h *scpluginv1.RequestHeader) (*runtime.Context, error) {
			return runtime.NewContext(ctx, h, runtime.WithContextFactory(func(ctx context.Context, h *scpluginv1.RequestHeader) (*sdk.Context, error) {
				return sdk.NewContext(ctx, sdk.RunInfo{Project: "project", Stack: h.GetStackName(), Mocks: passthroughMocks{}})
			}))
		},
	}
	return p.Provision(context.Background(), &scpluginv1.ProvisionRequest{
		Header: &scpluginv1.RequestHeader{
			StackName:     "base",
			Environment:   "prod",
			SccoreAddress: addr,
		},
		ResourceType:        awsApi.ResourceTypeS3Bucket,
		ResourceName:        "static-bucket",
		RegistrarPluginName: "cloudflare",
		RegistrarType:       "cloudflare",
	})
}

// The peer must stay open until Settle has drained the registrar ApplyTs: no
// PeerInvoke may be canceled, and both must complete before Provision returns.
func TestProvision_PeerClosedOnlyAfterSettle(t *testing.T) {
	core := &fakeSCCore{delay: 300 * time.Millisecond}
	resp, err := provisionWithRegistrar(t, core)
	require.NoError(t, err)
	require.NotNil(t, resp)

	rpcs, canceled, completed := core.counts()
	require.Zero(t, canceled, "a registrar PeerInvoke was canceled: the peer closed before runtime.Settle drained the ApplyTs")
	require.ElementsMatch(t, []string{"NewOverrideHeaderRule", "NewDnsRecord"}, rpcs)
	require.Equal(t, 2, completed, "every registrar PeerInvoke must complete before Provision returns")
}

// A registrar call that fails inside its ApplyT must fail Provision, not
// vanish: whatever it did not register would otherwise be planned as a delete
// under a green run.
func TestProvision_RegistrarFailureFailsProvision(t *testing.T) {
	core := &fakeSCCore{delay: 50 * time.Millisecond, fail: "rpc error: code = Canceled desc = context canceled"}
	resp, err := provisionWithRegistrar(t, core)
	require.Error(t, err)
	require.Nil(t, resp)
	require.Contains(t, err.Error(), "registrar call(s) to \"cloudflare\" failed")
	require.Contains(t, err.Error(), "NewOverrideHeaderRule")
	require.Contains(t, err.Error(), "context canceled")
}
