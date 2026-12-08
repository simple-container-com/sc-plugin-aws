// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pkg/errors"
	"github.com/samber/lo"

	sdkAws "github.com/pulumi/pulumi-aws/sdk/v6/go/aws"
	"github.com/pulumi/pulumi-aws/sdk/v6/go/aws/cloudtrail"
	"github.com/pulumi/pulumi-aws/sdk/v6/go/aws/s3"
	sdk "github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/simple-container-com/api/pkg/api"
	pApi "github.com/simple-container-com/api/pkg/clouds/pulumi/api"
	"github.com/simple-container-com/sc-plugin-aws/api"
)

// CloudTrailTrailOutput is the Ref of a provisioned aws-cloudtrail-trail.
type CloudTrailTrailOutput struct {
	Trail        *cloudtrail.Trail
	LogBucket    *s3.BucketV2
	BucketPolicy *s3.BucketPolicy
}

// CloudTrailTrail provisions a CloudTrail trail and its own private log
// bucket (public access blocked, encrypted, lifecycle-expired, writable only
// by CloudTrail on behalf of this trail, TLS-only).
func CloudTrailTrail(ctx *sdk.Context, stack api.Stack, input api.ResourceInput, params pApi.ProvisionParams) (*api.ResourceOutput, error) {
	if input.Descriptor.Type != aws.ResourceTypeCloudTrailTrail {
		return nil, errors.Errorf("unsupported cloudtrail trail type %q", input.Descriptor.Type)
	}
	cfg, ok := input.Descriptor.Config.Config.(*aws.CloudTrailTrailConfig)
	if !ok {
		return nil, errors.Errorf("failed to convert cloudtrail trail config for %q", input.Descriptor.Type)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	resName := input.ToResName(input.Descriptor.Name)
	trailName := cloudTrailTrailName(cfg, resName)
	if err := aws.ValidateCloudTrailTrailName(trailName); err != nil {
		return nil, err
	}
	creds, err := sesCredentialsAccount(&cfg.AccountConfig)
	if err != nil {
		return nil, err
	}
	params.Log.Info(ctx.Context(), "configure cloudtrail trail %q (multi-region %t, management events %s, %d s3 data event bucket(s), retention %d days)",
		trailName, cfg.IsMultiRegion(), cfg.ManagementReadWriteType(), len(cfg.S3DataEvents), cfg.RetentionDays())

	opts := []sdk.ResourceOption{sdk.Provider(params.Provider)}
	var tags sdk.StringMap
	if input.StackParams != nil {
		tags = pApi.BuildTagsFromStackParams(*input.StackParams).ToAWSTags()
	}

	// The trail is created in the provider's region; the bucket policy
	// must name the trail ARN before the trail exists, so account and
	// region are resolved up front (statically when the credentials carry
	// them, else from the provider).
	accountID := lo.If(cfg.Account != "", cfg.Account).Else(creds.Account)
	var account sdk.StringOutput
	if accountID != "" {
		account = sdk.String(accountID).ToStringOutput()
	} else {
		account = sdkAws.GetCallerIdentityOutput(ctx, sdkAws.GetCallerIdentityOutputArgs{}, sdk.Provider(params.Provider)).AccountId()
	}
	var region sdk.StringOutput
	if creds.Region != "" {
		region = sdk.String(creds.Region).ToStringOutput()
	} else {
		region = sdkAws.GetRegionOutput(ctx, sdkAws.GetRegionOutputArgs{}, sdk.Provider(params.Provider)).Name()
	}

	bucketName := account.ApplyT(func(acc string) (string, error) {
		return cloudTrailLogBucketName(trailName, acc)
	}).(sdk.StringOutput)
	bucket, err := s3.NewBucketV2(ctx, fmt.Sprintf("%s-trail-logs", resName), &s3.BucketV2Args{
		Bucket: bucketName,
		Tags:   tags,
	}, opts...)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to provision log bucket for trail %q", trailName)
	}

	accessBlock, err := s3.NewBucketPublicAccessBlock(ctx, fmt.Sprintf("%s-trail-logs-access-block", resName), &s3.BucketPublicAccessBlockArgs{
		Bucket:                bucket.ID(),
		BlockPublicAcls:       sdk.Bool(true),
		IgnorePublicAcls:      sdk.Bool(true),
		BlockPublicPolicy:     sdk.Bool(true),
		RestrictPublicBuckets: sdk.Bool(true),
	}, opts...)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to provision public access block for trail %q log bucket", trailName)
	}

	if _, err := s3.NewBucketOwnershipControls(ctx, fmt.Sprintf("%s-trail-logs-ownership", resName), &s3.BucketOwnershipControlsArgs{
		Bucket: bucket.ID(),
		Rule: &s3.BucketOwnershipControlsRuleArgs{
			ObjectOwnership: sdk.String("BucketOwnerEnforced"),
		},
	}, opts...); err != nil {
		return nil, errors.Wrapf(err, "failed to provision ownership controls for trail %q log bucket", trailName)
	}

	sseRule := &s3.BucketServerSideEncryptionConfigurationV2RuleApplyServerSideEncryptionByDefaultArgs{
		SseAlgorithm: sdk.String("AES256"),
	}
	if cfg.KmsKeyArn != "" {
		sseRule = &s3.BucketServerSideEncryptionConfigurationV2RuleApplyServerSideEncryptionByDefaultArgs{
			SseAlgorithm:   sdk.String("aws:kms"),
			KmsMasterKeyId: sdk.String(cfg.KmsKeyArn),
		}
	}
	if _, err := s3.NewBucketServerSideEncryptionConfigurationV2(ctx, fmt.Sprintf("%s-trail-logs-sse", resName), &s3.BucketServerSideEncryptionConfigurationV2Args{
		Bucket: bucket.ID(),
		Rules: s3.BucketServerSideEncryptionConfigurationV2RuleArray{
			s3.BucketServerSideEncryptionConfigurationV2RuleArgs{
				ApplyServerSideEncryptionByDefault: sseRule,
				BucketKeyEnabled:                   sdk.Bool(cfg.KmsKeyArn != ""),
			},
		},
	}, opts...); err != nil {
		return nil, errors.Wrapf(err, "failed to provision encryption for trail %q log bucket", trailName)
	}

	if _, err := s3.NewBucketLifecycleConfigurationV2(ctx, fmt.Sprintf("%s-trail-logs-lifecycle", resName), &s3.BucketLifecycleConfigurationV2Args{
		Bucket: bucket.ID(),
		Rules: s3.BucketLifecycleConfigurationV2RuleArray{
			s3.BucketLifecycleConfigurationV2RuleArgs{
				Id:     sdk.String("expire-trail-logs"),
				Status: sdk.String("Enabled"),
				Filter: &s3.BucketLifecycleConfigurationV2RuleFilterArgs{},
				Expiration: &s3.BucketLifecycleConfigurationV2RuleExpirationArgs{
					Days: sdk.Int(cfg.RetentionDays()),
				},
				AbortIncompleteMultipartUpload: &s3.BucketLifecycleConfigurationV2RuleAbortIncompleteMultipartUploadArgs{
					DaysAfterInitiation: sdk.Int(7),
				},
			},
		},
	}, opts...); err != nil {
		return nil, errors.Wrapf(err, "failed to provision lifecycle for trail %q log bucket", trailName)
	}

	bucketPolicy, err := s3.NewBucketPolicy(ctx, fmt.Sprintf("%s-trail-logs-policy", resName), &s3.BucketPolicyArgs{
		Bucket: bucket.ID(),
		Policy: sdk.All(bucket.Arn, account, region).ApplyT(func(args []any) (string, error) {
			acc, reg := args[1].(string), args[2].(string)
			return cloudTrailLogBucketPolicy(args[0].(string), acc, cloudTrailTrailArn(reg, acc, trailName))
		}).(sdk.StringOutput),
	}, append(opts, sdk.DependsOn([]sdk.Resource{accessBlock}))...)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to provision bucket policy for trail %q log bucket", trailName)
	}

	selectors := region.ApplyT(func(reg string) []cloudtrail.TrailAdvancedEventSelector {
		return cloudTrailAdvancedEventSelectors(cfg, awsPartition(reg))
	}).(cloudtrail.TrailAdvancedEventSelectorArrayOutput)

	trailArgs := &cloudtrail.TrailArgs{
		Name:                       sdk.String(trailName),
		S3BucketName:               bucket.Bucket,
		IsMultiRegionTrail:         sdk.Bool(cfg.IsMultiRegion()),
		IncludeGlobalServiceEvents: sdk.Bool(cfg.IncludesGlobalServiceEvents()),
		EnableLogFileValidation:    sdk.Bool(cfg.LogFileValidationEnabled()),
		EnableLogging:              sdk.Bool(true),
		AdvancedEventSelectors:     selectors,
		Tags:                       tags,
	}
	if cfg.KmsKeyArn != "" {
		trailArgs.KmsKeyId = sdk.String(cfg.KmsKeyArn)
	}
	// CloudTrail checks it can write to the bucket when the trail is
	// created, so the bucket policy must be in place first.
	trail, err := cloudtrail.NewTrail(ctx, fmt.Sprintf("%s-trail", resName), trailArgs,
		append(opts, sdk.DependsOn([]sdk.Resource{bucketPolicy}))...)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to provision cloudtrail trail %q", trailName)
	}

	ctx.Export(toCloudTrailTrailArnExport(resName), trail.Arn)
	ctx.Export(toCloudTrailTrailNameExport(resName), trail.Name)
	ctx.Export(toCloudTrailLogBucketNameExport(resName), bucket.Bucket)

	return &api.ResourceOutput{Ref: &CloudTrailTrailOutput{
		Trail:        trail,
		LogBucket:    bucket,
		BucketPolicy: bucketPolicy,
	}}, nil
}

// cloudTrailTrailName is `name`, or the env-suffixed resource name with
// SC's "--" separator collapsed (CloudTrail rejects adjacent dashes).
func cloudTrailTrailName(cfg *aws.CloudTrailTrailConfig, resName string) string {
	if cfg.Name != "" {
		return cfg.Name
	}
	for strings.Contains(resName, "--") {
		resName = strings.ReplaceAll(resName, "--", "-")
	}
	return resName
}

// cloudTrailLogBucketName is `<trail>-logs-<account>` (lower-cased), unique
// per account and stable across provisions.
func cloudTrailLogBucketName(trailName, account string) (string, error) {
	name := strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(trailName)) + "-logs-" + account
	if len(name) > 63 {
		return "", errors.Errorf("%s: log bucket name %q is longer than 63 characters; shorten the trail name", aws.ResourceTypeCloudTrailTrail, name)
	}
	return name, nil
}

func cloudTrailTrailArn(region, account, trailName string) string {
	return fmt.Sprintf("arn:%s:cloudtrail:%s:%s:trail/%s", awsPartition(region), region, account, trailName)
}

// cloudTrailLogBucketPolicy lets only CloudTrail, acting for this trail,
// read the bucket ACL and write log files under AWSLogs/<account>/, and
// denies any request not sent over TLS. Per
// https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html
func cloudTrailLogBucketPolicy(bucketArn, account, trailArn string) (string, error) {
	sourceArn := map[string]any{"aws:SourceArn": trailArn}
	doc, err := json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Sid":       "AWSCloudTrailAclCheck",
				"Effect":    "Allow",
				"Principal": map[string]any{"Service": "cloudtrail.amazonaws.com"},
				"Action":    "s3:GetBucketAcl",
				"Resource":  bucketArn,
				"Condition": map[string]any{"StringEquals": sourceArn},
			},
			map[string]any{
				"Sid":       "AWSCloudTrailWrite",
				"Effect":    "Allow",
				"Principal": map[string]any{"Service": "cloudtrail.amazonaws.com"},
				"Action":    "s3:PutObject",
				"Resource":  fmt.Sprintf("%s/AWSLogs/%s/*", bucketArn, account),
				"Condition": map[string]any{"StringEquals": map[string]any{
					"s3:x-amz-acl":  "bucket-owner-full-control",
					"aws:SourceArn": trailArn,
				}},
			},
			map[string]any{
				"Sid":       "DenyInsecureTransport",
				"Effect":    "Deny",
				"Principal": "*",
				"Action":    "s3:*",
				"Resource":  []string{bucketArn, bucketArn + "/*"},
				"Condition": map[string]any{"Bool": map[string]any{"aws:SecureTransport": "false"}},
			},
		},
	})
	if err != nil {
		return "", err
	}
	return string(doc), nil
}

// cloudTrailAdvancedEventSelectors builds the trail's advanced event
// selectors: one for management events (unless None) and one per
// s3DataEvents bucket.
func cloudTrailAdvancedEventSelectors(cfg *aws.CloudTrailTrailConfig, partition string) []cloudtrail.TrailAdvancedEventSelector {
	field := func(name string, equals ...string) cloudtrail.TrailAdvancedEventSelectorFieldSelector {
		return cloudtrail.TrailAdvancedEventSelectorFieldSelector{Field: name, Equals: equals}
	}
	var selectors []cloudtrail.TrailAdvancedEventSelector
	switch cfg.ManagementReadWriteType() {
	case aws.CloudTrailReadWriteAll:
		selectors = append(selectors, cloudtrail.TrailAdvancedEventSelector{
			Name:           lo.ToPtr("Management events"),
			FieldSelectors: []cloudtrail.TrailAdvancedEventSelectorFieldSelector{field("eventCategory", "Management")},
		})
	case aws.CloudTrailReadWriteWriteOnly:
		selectors = append(selectors, cloudtrail.TrailAdvancedEventSelector{
			Name: lo.ToPtr("Management write events"),
			FieldSelectors: []cloudtrail.TrailAdvancedEventSelectorFieldSelector{
				field("eventCategory", "Management"),
				field("readOnly", "false"),
			},
		})
	}
	for _, de := range cfg.S3DataEvents {
		bucket := strings.TrimSpace(de.Bucket)
		fs := []cloudtrail.TrailAdvancedEventSelectorFieldSelector{
			field("eventCategory", "Data"),
			field("resources.type", "AWS::S3::Object"),
			{Field: "resources.ARN", StartsWiths: []string{fmt.Sprintf("arn:%s:s3:::%s/", partition, bucket)}},
		}
		switch de.EffectiveReadWriteType() {
		case aws.CloudTrailReadWriteReadOnly:
			fs = append(fs, field("readOnly", "true"))
		case aws.CloudTrailReadWriteWriteOnly:
			fs = append(fs, field("readOnly", "false"))
		}
		selectors = append(selectors, cloudtrail.TrailAdvancedEventSelector{
			Name:           lo.ToPtr(fmt.Sprintf("S3 data events: %s (%s)", bucket, de.EffectiveReadWriteType())),
			FieldSelectors: fs,
		})
	}
	return selectors
}

func toCloudTrailTrailArnExport(resName string) string {
	return fmt.Sprintf("%s-trail-arn", resName)
}

func toCloudTrailTrailNameExport(resName string) string {
	return fmt.Sprintf("%s-trail-name", resName)
}

func toCloudTrailLogBucketNameExport(resName string) string {
	return fmt.Sprintf("%s-trail-log-bucket-name", resName)
}
