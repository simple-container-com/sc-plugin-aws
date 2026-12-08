// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"context"
	"sync"
	"testing"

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

const tokIamAccessKey = "aws:iam/accessKey:AccessKey"

// bucketMocks records the logical name of every resource per type token and
// gives each access key a distinct id/secret derived from its name.
type bucketMocks struct {
	mu    sync.Mutex
	names map[string][]string
}

func (m *bucketMocks) Call(args sdk.MockCallArgs) (resource.PropertyMap, error) {
	return args.Args, nil
}

func (m *bucketMocks) NewResource(args sdk.MockResourceArgs) (string, resource.PropertyMap, error) {
	out := args.Inputs.Copy()
	id := args.Name + "-id"
	switch args.TypeToken {
	case tokIamAccessKey:
		id = "AKIA-" + args.Name
		out["secret"] = resource.MakeSecret(resource.NewStringProperty("secret-of-" + args.Name))
	case "aws:iam/user:User":
		out["name"] = resource.NewStringProperty(args.Name)
		out["arn"] = resource.NewStringProperty("arn:aws:iam::123456789012:user/" + args.Name)
	case "aws:s3/bucket:Bucket":
		out["arn"] = resource.NewStringProperty("arn:aws:s3:::" + args.Name)
	}
	m.mu.Lock()
	if m.names == nil {
		m.names = map[string][]string{}
	}
	m.names[args.TypeToken] = append(m.names[args.TypeToken], args.Name)
	m.mu.Unlock()
	return id, out, nil
}

func runS3Bucket(t *testing.T, cfg *aws.S3Bucket) (map[string]string, *bucketMocks, error) {
	t.Helper()
	mocks := &bucketMocks{}
	values := map[string]string{}
	err := sdk.RunErr(func(ctx *sdk.Context) error {
		provider, err := sdkAws.NewProvider(ctx, "aws", &sdkAws.ProviderArgs{})
		if err != nil {
			return err
		}
		_, err = S3Bucket(ctx, api.Stack{Name: "blog"}, api.ResourceInput{
			Descriptor: &api.ResourceDescriptor{
				Type:   aws.ResourceTypeS3Bucket,
				Name:   "blog-media",
				Config: api.Config{Config: cfg},
			},
			StackParams: &api.StackParams{StackName: "blog", Environment: "prod"},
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

func TestBucketAccessKeyResourceName(t *testing.T) {
	// 0 (unset) and 1 must be byte-for-byte the pre-rotation name, or every
	// existing stack would replace its key on the next provision.
	require.Equal(t, "blog-media--prod-access-key", bucketAccessKeyResourceName("blog-media--prod", 0))
	require.Equal(t, "blog-media--prod-access-key", bucketAccessKeyResourceName("blog-media--prod", 1))
	require.Equal(t, "blog-media--prod-access-key-v2", bucketAccessKeyResourceName("blog-media--prod", 2))
	require.Equal(t, "blog-media--prod-access-key-v17", bucketAccessKeyResourceName("blog-media--prod", 17))
}

func TestS3Bucket_AccessKeyVersionUnsetOrOneKeepsLogicalName(t *testing.T) {
	for _, version := range []int{0, 1} {
		values, mocks, err := runS3Bucket(t, &aws.S3Bucket{AccessKeyVersion: version})
		require.NoError(t, err)
		require.Equal(t, []string{"blog-media--prod-access-key"}, mocks.names[tokIamAccessKey], "version %d", version)
		require.Equal(t, "AKIA-blog-media--prod-access-key", values["blog-media--prod-access-key-name"])
		require.Equal(t, "secret-of-blog-media--prod-access-key", values["blog-media--prod-access-key-secret"])
	}
}

func TestS3Bucket_AccessKeyVersionRotatesKeyAndExports(t *testing.T) {
	values, mocks, err := runS3Bucket(t, &aws.S3Bucket{AccessKeyVersion: 2})
	require.NoError(t, err)
	// Exactly one key, under the versioned name: Pulumi creates it and
	// deletes the old "-access-key" resource in the same update.
	require.Equal(t, []string{"blog-media--prod-access-key-v2"}, mocks.names[tokIamAccessKey])
	// Export names are unchanged, so the compute processor (S3_* env vars,
	// ${resource:blog-media.access-key|secret-key}) follows the new key.
	require.Equal(t, "AKIA-blog-media--prod-access-key-v2", values[toBucketAccessKeyIdExport("blog-media--prod")])
	require.Equal(t, "secret-of-blog-media--prod-access-key-v2", values[toBucketAccessKeySecretExport("blog-media--prod")])
	// Nothing else is renamed.
	require.Equal(t, []string{"blog-media--prod-user"}, mocks.names["aws:iam/user:User"])
	require.Equal(t, []string{"blog-media--prod"}, mocks.names["aws:s3/bucket:Bucket"])
}

func TestS3Bucket_NegativeAccessKeyVersionRejected(t *testing.T) {
	_, mocks, err := runS3Bucket(t, &aws.S3Bucket{AccessKeyVersion: -1})
	require.ErrorContains(t, err, "accessKeyVersion")
	require.Empty(t, mocks.names[tokIamAccessKey])
}
