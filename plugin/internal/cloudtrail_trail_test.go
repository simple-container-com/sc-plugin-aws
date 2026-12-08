// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	sdkAws "github.com/pulumi/pulumi-aws/sdk/v6/go/aws"
	"github.com/pulumi/pulumi-aws/sdk/v6/go/aws/cloudtrail"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	sdk "github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/samber/lo"
	"github.com/stretchr/testify/require"

	"github.com/simple-container-com/api/pkg/api"
	"github.com/simple-container-com/api/pkg/api/logger"
	pApi "github.com/simple-container-com/api/pkg/clouds/pulumi/api"
	"github.com/simple-container-com/api/pkg/plugin/runtime"
	"github.com/simple-container-com/sc-plugin-aws/api"
)

const (
	tokCloudTrailTrail   = "aws:cloudtrail/trail:Trail"
	tokS3BucketV2        = "aws:s3/bucketV2:BucketV2"
	tokS3BucketPolicy    = "aws:s3/bucketPolicy:BucketPolicy"
	tokS3AccessBlock     = "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock"
	tokS3Sse             = "aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2"
	tokS3Lifecycle       = "aws:s3/bucketLifecycleConfigurationV2:BucketLifecycleConfigurationV2"
	tokS3OwnershipCtrl   = "aws:s3/bucketOwnershipControls:BucketOwnershipControls"
	tokGetCallerIdentity = "aws:index/getCallerIdentity:getCallerIdentity"
	tokGetRegion         = "aws:index/getRegion:getRegion"
)

type (
	cloudTrailSelector      = cloudtrail.TrailAdvancedEventSelector
	cloudTrailFieldSelector = cloudtrail.TrailAdvancedEventSelectorFieldSelector
)

type trailMocks struct {
	mu        sync.Mutex
	resources map[string][]resource.PropertyMap
	deps      map[string][]string
	calls     []string
}

func (m *trailMocks) Call(args sdk.MockCallArgs) (resource.PropertyMap, error) {
	m.mu.Lock()
	m.calls = append(m.calls, args.Token)
	m.mu.Unlock()
	switch args.Token {
	case tokGetCallerIdentity:
		return resource.NewPropertyMapFromMap(map[string]any{"accountId": "999999999999", "arn": "a", "userId": "u", "id": "i"}), nil
	case tokGetRegion:
		return resource.NewPropertyMapFromMap(map[string]any{"name": "us-west-2", "id": "us-west-2", "description": "d", "endpoint": "e"}), nil
	}
	return args.Args, nil
}

func (m *trailMocks) NewResource(args sdk.MockResourceArgs) (string, resource.PropertyMap, error) {
	out := args.Inputs.Copy()
	switch args.TypeToken {
	case tokS3BucketV2:
		out["arn"] = resource.NewStringProperty("arn:aws:s3:::" + out["bucket"].StringValue())
	case tokCloudTrailTrail:
		out["arn"] = resource.NewStringProperty("arn:aws:cloudtrail:eu-central-1:645119433725:trail/" + out["name"].StringValue())
	}
	m.mu.Lock()
	if m.resources == nil {
		m.resources = map[string][]resource.PropertyMap{}
		m.deps = map[string][]string{}
	}
	m.resources[args.TypeToken] = append(m.resources[args.TypeToken], out)
	for _, d := range args.RegisterRPC.GetDependencies() {
		m.deps[args.TypeToken] = append(m.deps[args.TypeToken], d)
	}
	m.mu.Unlock()
	return args.Name + "-id", out, nil
}

func (m *trailMocks) one(t *testing.T, token string) resource.PropertyMap {
	t.Helper()
	require.Len(t, m.resources[token], 1, token)
	return m.resources[token][0]
}

var trailTestCreds = aws.AccountConfig{
	Account:     "645119433725",
	Credentials: api.Credentials{Credentials: `{"region":"eu-central-1","accessKey":"x","secretAccessKey":"y"}`},
}

func runCloudTrailTrail(t *testing.T, cfg *aws.CloudTrailTrailConfig) (map[string]string, *trailMocks, error) {
	t.Helper()
	mocks := &trailMocks{}
	values := map[string]string{}
	err := sdk.RunErr(func(ctx *sdk.Context) error {
		provider, err := sdkAws.NewProvider(ctx, "aws", &sdkAws.ProviderArgs{})
		if err != nil {
			return err
		}
		out, err := CloudTrailTrail(ctx, api.Stack{Name: "alphamind-co"}, api.ResourceInput{
			Descriptor: &api.ResourceDescriptor{
				Type:   aws.ResourceTypeCloudTrailTrail,
				Name:   "account-trail",
				Config: api.Config{Config: cfg},
			},
			StackParams: &api.StackParams{StackName: "alphamind-co", Environment: "prod"},
		}, pApi.ProvisionParams{Log: logger.New(), Provider: provider})
		if err != nil {
			return err
		}
		require.IsType(t, &CloudTrailTrailOutput{}, out.Ref)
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

type trailPolicyDoc struct {
	Statement []struct {
		Sid       string
		Effect    string
		Principal any
		Action    string
		Resource  any
		Condition map[string]map[string]string
	}
}

func TestCloudTrailLogBucketPolicy(t *testing.T) {
	trailArn := "arn:aws:cloudtrail:eu-central-1:645119433725:trail/account-trail-prod"
	doc, err := cloudTrailLogBucketPolicy("arn:aws:s3:::b", "645119433725", trailArn)
	require.NoError(t, err)
	var p trailPolicyDoc
	require.NoError(t, json.Unmarshal([]byte(doc), &p))
	require.Len(t, p.Statement, 3)

	acl := p.Statement[0]
	require.Equal(t, "Allow", acl.Effect)
	require.Equal(t, map[string]any{"Service": "cloudtrail.amazonaws.com"}, acl.Principal)
	require.Equal(t, "s3:GetBucketAcl", acl.Action)
	require.Equal(t, "arn:aws:s3:::b", acl.Resource)
	require.Equal(t, map[string]map[string]string{"StringEquals": {"aws:SourceArn": trailArn}}, acl.Condition)

	write := p.Statement[1]
	require.Equal(t, "Allow", write.Effect)
	require.Equal(t, "s3:PutObject", write.Action)
	require.Equal(t, "arn:aws:s3:::b/AWSLogs/645119433725/*", write.Resource)
	require.Equal(t, map[string]map[string]string{"StringEquals": {
		"s3:x-amz-acl":  "bucket-owner-full-control",
		"aws:SourceArn": trailArn,
	}}, write.Condition)

	tls := p.Statement[2]
	require.Equal(t, "Deny", tls.Effect)
	require.Equal(t, "*", tls.Principal)
	require.Equal(t, []any{"arn:aws:s3:::b", "arn:aws:s3:::b/*"}, tls.Resource)
	require.Equal(t, map[string]map[string]string{"Bool": {"aws:SecureTransport": "false"}}, tls.Condition)
}

func TestCloudTrailAdvancedEventSelectors(t *testing.T) {
	// Defaults: management events only, no readOnly filter.
	sel := cloudTrailAdvancedEventSelectors(&aws.CloudTrailTrailConfig{}, "aws")
	require.Len(t, sel, 1)
	require.Len(t, sel[0].FieldSelectors, 1)
	require.Equal(t, "eventCategory", sel[0].FieldSelectors[0].Field)
	require.Equal(t, []string{"Management"}, sel[0].FieldSelectors[0].Equals)

	sel = cloudTrailAdvancedEventSelectors(&aws.CloudTrailTrailConfig{
		ManagementEvents: &aws.CloudTrailManagementEvents{ReadWriteType: "WriteOnly"},
		S3DataEvents: []aws.CloudTrailS3DataEvents{
			{Bucket: "blog-media"},
			{Bucket: "blog-backups", ReadWriteType: "ReadOnly"},
			{Bucket: "blog-uploads", ReadWriteType: "WriteOnly"},
		},
	}, "aws")
	require.Len(t, sel, 4)
	require.Equal(t, []string{"false"}, fieldEquals(t, sel[0], "readOnly"))

	for i, want := range []struct {
		bucket   string
		readOnly []string
	}{{"blog-media", nil}, {"blog-backups", []string{"true"}}, {"blog-uploads", []string{"false"}}} {
		s := sel[i+1]
		require.Equal(t, []string{"Data"}, fieldEquals(t, s, "eventCategory"))
		require.Equal(t, []string{"AWS::S3::Object"}, fieldEquals(t, s, "resources.type"))
		arn := lo.Filter(s.FieldSelectors, func(f cloudTrailFieldSelector, _ int) bool { return f.Field == "resources.ARN" })
		require.Len(t, arn, 1)
		require.Equal(t, []string{"arn:aws:s3:::" + want.bucket + "/"}, arn[0].StartsWiths)
		if want.readOnly == nil {
			require.Len(t, s.FieldSelectors, 3, "All: no readOnly filter")
		} else {
			require.Equal(t, want.readOnly, fieldEquals(t, s, "readOnly"))
		}
	}

	// None: data events only.
	sel = cloudTrailAdvancedEventSelectors(&aws.CloudTrailTrailConfig{
		ManagementEvents: &aws.CloudTrailManagementEvents{ReadWriteType: "None"},
		S3DataEvents:     []aws.CloudTrailS3DataEvents{{Bucket: "b-1"}},
	}, "aws-us-gov")
	require.Len(t, sel, 1)
	require.Equal(t, []string{"Data"}, fieldEquals(t, sel[0], "eventCategory"))
	require.Contains(t, sel[0].FieldSelectors[2].StartsWiths, "arn:aws-us-gov:s3:::b-1/")
}

func fieldEquals(t *testing.T, s cloudTrailSelector, field string) []string {
	t.Helper()
	for _, f := range s.FieldSelectors {
		if f.Field == field {
			return f.Equals
		}
	}
	t.Fatalf("no %q field selector", field)
	return nil
}

func TestCloudTrailTrailName(t *testing.T) {
	require.Equal(t, "account-trail-prod", cloudTrailTrailName(&aws.CloudTrailTrailConfig{}, "account-trail--prod"))
	require.Equal(t, "custom", cloudTrailTrailName(&aws.CloudTrailTrailConfig{Name: "custom"}, "account-trail--prod"))

	name, err := cloudTrailLogBucketName("Account_Trail.prod", "645119433725")
	require.NoError(t, err)
	require.Equal(t, "account-trail-prod-logs-645119433725", name)
	_, err = cloudTrailLogBucketName("a-very-long-trail-name-that-does-not-fit-the-limit", "645119433725")
	require.ErrorContains(t, err, "longer than 63")
}

func TestCloudTrailTrail_ProvisionsDefaults(t *testing.T) {
	values, mocks, err := runCloudTrailTrail(t, &aws.CloudTrailTrailConfig{AccountConfig: trailTestCreds})
	require.NoError(t, err)

	bucket := mocks.one(t, tokS3BucketV2)
	require.Equal(t, "account-trail-prod-logs-645119433725", bucket["bucket"].StringValue())

	pab := mocks.one(t, tokS3AccessBlock)
	for _, k := range []resource.PropertyKey{"blockPublicAcls", "ignorePublicAcls", "blockPublicPolicy", "restrictPublicBuckets"} {
		require.True(t, pab[k].BoolValue(), string(k))
	}
	require.Equal(t, "BucketOwnerEnforced", mocks.one(t, tokS3OwnershipCtrl)["rule"].ObjectValue()["objectOwnership"].StringValue())

	sse := mocks.one(t, tokS3Sse)["rules"].ArrayValue()[0].ObjectValue()["applyServerSideEncryptionByDefault"].ObjectValue()
	require.Equal(t, "AES256", sse["sseAlgorithm"].StringValue())

	rule := mocks.one(t, tokS3Lifecycle)["rules"].ArrayValue()[0].ObjectValue()
	require.Equal(t, "Enabled", rule["status"].StringValue())
	require.Equal(t, float64(365), rule["expiration"].ObjectValue()["days"].NumberValue())

	policy := mocks.one(t, tokS3BucketPolicy)["policy"].StringValue()
	require.Contains(t, policy, `"aws:SourceArn":"arn:aws:cloudtrail:eu-central-1:645119433725:trail/account-trail-prod"`)
	require.Contains(t, policy, `"arn:aws:s3:::account-trail-prod-logs-645119433725/AWSLogs/645119433725/*"`)

	trail := mocks.one(t, tokCloudTrailTrail)
	require.Equal(t, "account-trail-prod", trail["name"].StringValue())
	require.Equal(t, "account-trail-prod-logs-645119433725", trail["s3BucketName"].StringValue())
	require.True(t, trail["isMultiRegionTrail"].BoolValue())
	require.True(t, trail["includeGlobalServiceEvents"].BoolValue())
	require.True(t, trail["enableLogFileValidation"].BoolValue())
	require.True(t, trail["enableLogging"].BoolValue())
	require.False(t, trail.HasValue("kmsKeyId"))
	sels := trail["advancedEventSelectors"].ArrayValue()
	require.Len(t, sels, 1)
	require.Equal(t, "Management events", sels[0].ObjectValue()["name"].StringValue())

	// Trail is created only after the bucket policy exists.
	require.NotEmpty(t, mocks.deps[tokCloudTrailTrail])
	require.Contains(t, mocks.deps[tokCloudTrailTrail], "urn:pulumi:stack::project::aws:s3/bucketPolicy:BucketPolicy::account-trail--prod-trail-logs-policy")

	require.NotContains(t, mocks.calls, tokGetCallerIdentity)
	require.NotContains(t, mocks.calls, tokGetRegion)
	require.Equal(t, map[string]string{
		"account-trail--prod-trail-arn":             "arn:aws:cloudtrail:eu-central-1:645119433725:trail/account-trail-prod",
		"account-trail--prod-trail-name":            "account-trail-prod",
		"account-trail--prod-trail-log-bucket-name": "account-trail-prod-logs-645119433725",
	}, values)
}

func TestCloudTrailTrail_CustomConfig(t *testing.T) {
	kms := "arn:aws:kms:eu-central-1:645119433725:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	_, mocks, err := runCloudTrailTrail(t, &aws.CloudTrailTrailConfig{
		AccountConfig:              aws.AccountConfig{Credentials: api.Credentials{Credentials: `{"accessKey":"x","secretAccessKey":"y"}`}},
		Name:                       "org-audit",
		MultiRegion:                lo.ToPtr(false),
		IncludeGlobalServiceEvents: lo.ToPtr(false),
		EnableLogFileValidation:    lo.ToPtr(false),
		ManagementEvents:           &aws.CloudTrailManagementEvents{ReadWriteType: "WriteOnly"},
		S3DataEvents:               []aws.CloudTrailS3DataEvents{{Bucket: "blog-media", ReadWriteType: "WriteOnly"}},
		LogBucket:                  &aws.CloudTrailLogBucket{RetentionDays: 90},
		KmsKeyArn:                  kms,
	})
	require.NoError(t, err)

	// No account/region in the credentials: both come from the provider.
	require.Contains(t, mocks.calls, tokGetCallerIdentity)
	require.Contains(t, mocks.calls, tokGetRegion)
	require.Equal(t, "org-audit-logs-999999999999", mocks.one(t, tokS3BucketV2)["bucket"].StringValue())
	require.Contains(t, mocks.one(t, tokS3BucketPolicy)["policy"].StringValue(), "arn:aws:cloudtrail:us-west-2:999999999999:trail/org-audit")

	sse := mocks.one(t, tokS3Sse)["rules"].ArrayValue()[0].ObjectValue()
	require.True(t, sse["bucketKeyEnabled"].BoolValue())
	require.Equal(t, "aws:kms", sse["applyServerSideEncryptionByDefault"].ObjectValue()["sseAlgorithm"].StringValue())
	require.Equal(t, kms, sse["applyServerSideEncryptionByDefault"].ObjectValue()["kmsMasterKeyId"].StringValue())
	require.Equal(t, float64(90), mocks.one(t, tokS3Lifecycle)["rules"].ArrayValue()[0].ObjectValue()["expiration"].ObjectValue()["days"].NumberValue())

	trail := mocks.one(t, tokCloudTrailTrail)
	require.Equal(t, "org-audit", trail["name"].StringValue())
	require.False(t, trail["isMultiRegionTrail"].BoolValue())
	require.False(t, trail["includeGlobalServiceEvents"].BoolValue())
	require.False(t, trail["enableLogFileValidation"].BoolValue())
	require.Equal(t, kms, trail["kmsKeyId"].StringValue())
	require.Len(t, trail["advancedEventSelectors"].ArrayValue(), 2)
}

func TestCloudTrailTrail_RejectsInvalidConfigBeforeCreatingResources(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg     *aws.CloudTrailTrailConfig
		wantErr string
	}{
		"bad management type": {&aws.CloudTrailTrailConfig{ManagementEvents: &aws.CloudTrailManagementEvents{ReadWriteType: "ReadOnly"}}, "managementEvents.readWriteType"},
		"bad data type":       {&aws.CloudTrailTrailConfig{S3DataEvents: []aws.CloudTrailS3DataEvents{{Bucket: "b-1", ReadWriteType: "None"}}}, "s3DataEvents[0].readWriteType"},
		"bucket arn":          {&aws.CloudTrailTrailConfig{S3DataEvents: []aws.CloudTrailS3DataEvents{{Bucket: "arn:aws:s3:::b"}}}, "s3DataEvents[0].bucket"},
		"records nothing":     {&aws.CloudTrailTrailConfig{ManagementEvents: &aws.CloudTrailManagementEvents{ReadWriteType: "None"}}, "record nothing"},
		"bad name":            {&aws.CloudTrailTrailConfig{Name: "my--trail"}, "trail name"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.cfg.AccountConfig = trailTestCreds
			_, mocks, err := runCloudTrailTrail(t, tc.cfg)
			require.ErrorContains(t, err, tc.wantErr)
			require.Len(t, mocks.resources, 1, "only the test's provider may exist")
		})
	}
}
