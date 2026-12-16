// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/samber/lo"

	sdkAws "github.com/pulumi/pulumi-aws/sdk/v6/go/aws"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	sdk "github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/stretchr/testify/require"

	"github.com/simple-container-com/api/pkg/api"
	"github.com/simple-container-com/api/pkg/api/logger"
	pApi "github.com/simple-container-com/api/pkg/clouds/pulumi/api"
	"github.com/simple-container-com/api/pkg/plugin/runtime"
	"github.com/simple-container-com/sc-plugin-aws/api"
)

const (
	tokIamUser       = "aws:iam/user:User"
	tokIamUserPolicy = "aws:iam/userPolicy:UserPolicy"
)

// writerMocks records every resource's logical name per type token and the
// policy document of every inline user policy.
type writerMocks struct {
	bucketMocks
	mu       sync.Mutex
	policies map[string]string
}

func (m *writerMocks) NewResource(args sdk.MockResourceArgs) (string, resource.PropertyMap, error) {
	if args.TypeToken == tokIamUserPolicy {
		m.mu.Lock()
		if m.policies == nil {
			m.policies = map[string]string{}
		}
		m.policies[args.Name] = args.Inputs["policy"].StringValue()
		m.mu.Unlock()
	}
	return m.bucketMocks.NewResource(args)
}

var appImagesWriter = aws.S3BucketWriter{
	Name:     "app-images",
	Actions:  []string{"s3:PutObject", "s3:DeleteObject"},
	Prefixes: []string{"profiles/", "accounts/"},
}

func runS3BucketWithWriters(t *testing.T, descriptorName string, cfg *aws.S3Bucket) (map[string]string, *writerMocks, error) {
	t.Helper()
	mocks := &writerMocks{}
	values := map[string]string{}
	err := sdk.RunErr(func(ctx *sdk.Context) error {
		provider, err := sdkAws.NewProvider(ctx, "aws", &sdkAws.ProviderArgs{})
		if err != nil {
			return err
		}
		_, err = S3Bucket(ctx, api.Stack{Name: "parent"}, api.ResourceInput{
			Descriptor: &api.ResourceDescriptor{
				Type:   aws.ResourceTypeS3Bucket,
				Name:   descriptorName,
				Config: api.Config{Config: cfg},
			},
			StackParams: &api.StackParams{StackName: "parent", Environment: "prod"},
		}, pApi.ProvisionParams{Log: logger.New(), Provider: provider})
		if err != nil {
			return err
		}
		exports, err := runtime.HarvestExports(context.Background(), ctx)
		if err != nil {
			return err
		}
		for k, v := range exports {
			values[k] = v.GetStringValue()
		}
		return nil
	}, sdk.WithMocks("project", "stack", mocks))
	return values, mocks, err
}

func TestS3Bucket_WithoutWritersCreatesNoExtraIAM(t *testing.T) {
	_, mocks, err := runS3BucketWithWriters(t, "logos", &aws.S3Bucket{})
	require.NoError(t, err)
	require.Equal(t, []string{"logos--prod-user"}, mocks.names[tokIamUser])
	require.Equal(t, []string{"logos--prod-access-key"}, mocks.names[tokIamAccessKey])
	require.Empty(t, mocks.names[tokIamUserPolicy])
}

func TestS3Bucket_WriterGetsUserPolicyAndKey(t *testing.T) {
	values, mocks, err := runS3BucketWithWriters(t, "logos", &aws.S3Bucket{Writers: []aws.S3BucketWriter{appImagesWriter}})
	require.NoError(t, err)

	// The bucket user and its key are untouched; the writer adds its own.
	require.ElementsMatch(t, []string{"logos--prod-user", "logos--prod-writer-app-images"}, mocks.names[tokIamUser])
	require.ElementsMatch(t, []string{"logos--prod-access-key", "logos--prod-writer-app-images-access-key"}, mocks.names[tokIamAccessKey])
	require.Equal(t, []string{"logos--prod-writer-app-images-policy"}, mocks.names[tokIamUserPolicy])

	var policy struct {
		Statement []struct {
			Effect   string
			Action   []string
			Resource []string
		}
	}
	require.NoError(t, json.Unmarshal([]byte(mocks.policies["logos--prod-writer-app-images-policy"]), &policy))
	require.Len(t, policy.Statement, 1)
	require.Equal(t, "Allow", policy.Statement[0].Effect)
	require.Equal(t, []string{"s3:PutObject", "s3:DeleteObject"}, policy.Statement[0].Action)
	require.Equal(t, []string{
		"arn:aws:s3:::logos--prod/profiles/*",
		"arn:aws:s3:::logos--prod/accounts/*",
	}, policy.Statement[0].Resource)

	require.Equal(t, "AKIA-logos--prod-writer-app-images-access-key", values[toBucketWriterAccessKeyIdExport("logos--prod", "app-images")])
	require.Equal(t, "secret-of-logos--prod-writer-app-images-access-key", values[toBucketWriterAccessKeySecretExport("logos--prod", "app-images")])
	// The bucket user's exports still carry the bucket user's key.
	require.Equal(t, "AKIA-logos--prod-access-key", values[toBucketAccessKeyIdExport("logos--prod")])
}

func TestS3Bucket_InvalidWriterCreatesNothing(t *testing.T) {
	for name, cfg := range map[string]*aws.S3Bucket{
		"forbidden action": {Writers: []aws.S3BucketWriter{{Name: "w", Actions: []string{"s3:*"}, Prefixes: []string{"p/"}}}},
		"no prefix":        {Writers: []aws.S3BucketWriter{{Name: "w", Actions: []string{"s3:PutObject"}}}},
		"name too long": {Writers: []aws.S3BucketWriter{{
			Name: "a-writer-name-long-enough-to-push-the-iam-user-past-64", Actions: []string{"s3:PutObject"}, Prefixes: []string{"p/"},
		}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, mocks, err := runS3BucketWithWriters(t, "logos", cfg)
			require.Error(t, err)
			// Only the test's own provider exists: no bucket, user, policy or key.
			require.Equal(t, []string{"pulumi:providers:aws"}, lo.Keys(mocks.names), "no resource may be created for an invalid writer")
		})
	}
}

func TestS3BucketComputeProcessor_WriterKeysOnlyAsPlaceholders(t *testing.T) {
	mocks := &sesParentMocks{outputs: map[string]string{
		"logos--prod-bucket-name":                         "logos--prod",
		"logos--prod-bucket-region":                       "eu-central-1",
		"logos--prod-access-key-name":                     "AKIABUCKET",
		"logos--prod-access-key-secret":                   "bucket-secret",
		"logos--prod-writer-app-images-access-key-name":   "AKIAWRITER",
		"logos--prod-writer-app-images-access-key-secret": "writer-secret",
	}, secret: []string{"logos--prod-access-key-secret", "logos--prod-writer-app-images-access-key-secret"}}
	collector := newIfNotExistCollector()
	err := sdk.RunErr(func(ctx *sdk.Context) error {
		_, err := S3BucketComputeProcessor(ctx, api.Stack{Name: "app"}, api.ResourceInput{
			Descriptor: &api.ResourceDescriptor{
				Type:   aws.ResourceTypeS3Bucket,
				Name:   "logos",
				Config: api.Config{Config: &aws.S3Bucket{Writers: []aws.S3BucketWriter{appImagesWriter}}},
			},
			StackParams: &api.StackParams{StackName: "app", Environment: "prod"},
		}, collector, pApi.ProvisionParams{Log: logger.New(), ParentStack: &sesTestParent})
		return err
	}, sdk.WithMocks("project", "stack", mocks))
	require.NoError(t, err)

	require.Equal(t, map[string]string{
		"bucket":                "logos--prod",
		"region":                "eu-central-1",
		"access-key":            "AKIABUCKET",
		"secret-key":            "bucket-secret",
		"app-images-access-key": "AKIAWRITER",
		"app-images-secret-key": "writer-secret",
	}, collector.tpl["logos"])
	for name, value := range collector.secret {
		require.NotEqual(t, "writer-secret", value, "writer secret leaked into env var %s", name)
		require.NotEqual(t, "AKIAWRITER", value, "writer key id leaked into env var %s", name)
	}
	for name, value := range collector.env {
		require.NotEqual(t, "AKIAWRITER", value, "writer key id leaked into env var %s", name)
	}
}

func TestS3BucketComputeProcessor_MissingWriterExportFails(t *testing.T) {
	// A parent provisioned before the writer was declared has no writer
	// exports; the consumer must fail rather than deploy without the key.
	mocks := &sesParentMocks{outputs: map[string]string{
		"logos--prod-bucket-name":       "logos--prod",
		"logos--prod-bucket-region":     "eu-central-1",
		"logos--prod-access-key-name":   "AKIABUCKET",
		"logos--prod-access-key-secret": "bucket-secret",
	}, secret: []string{"logos--prod-access-key-secret"}}
	err := sdk.RunErr(func(ctx *sdk.Context) error {
		_, err := S3BucketComputeProcessor(ctx, api.Stack{Name: "app"}, api.ResourceInput{
			Descriptor: &api.ResourceDescriptor{
				Type:   aws.ResourceTypeS3Bucket,
				Name:   "logos",
				Config: api.Config{Config: &aws.S3Bucket{Writers: []aws.S3BucketWriter{appImagesWriter}}},
			},
			StackParams: &api.StackParams{StackName: "app", Environment: "prod"},
		}, newIfNotExistCollector(), pApi.ProvisionParams{Log: logger.New(), ParentStack: &sesTestParent})
		return err
	}, sdk.WithMocks("project", "stack", mocks))
	require.ErrorContains(t, err, "app-images")
}
