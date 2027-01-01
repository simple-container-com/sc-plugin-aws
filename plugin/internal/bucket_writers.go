// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"encoding/json"
	"fmt"

	"github.com/pkg/errors"

	"github.com/pulumi/pulumi-aws/sdk/v6/go/aws/iam"
	"github.com/pulumi/pulumi-aws/sdk/v6/go/aws/s3"
	sdk "github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	aws "github.com/simple-container-com/sc-plugin-aws/api"
)

// iamUserNameMaxLen is IAM's limit on a user name. Pulumi auto-names a user
// "<logical name>-<7 hex>", so the logical name may use at most
// iamUserNameMaxLen - autoNameSuffixLen characters.
const (
	iamUserNameMaxLen = 64
	autoNameSuffixLen = 8
)

// BucketWriterOutput is one provisioned prefix-scoped writer.
type BucketWriterOutput struct {
	Name      string
	User      *iam.User
	Policy    *iam.UserPolicy
	AccessKey *iam.AccessKey
}

// createBucketWriters creates, per writer, an IAM user, an inline policy
// allowing only the writer's actions on <bucket>/<prefix>*, and an access
// key, and exports the key for S3BucketComputeProcessor. The bucket policy is
// left alone: within the account an identity policy is enough, and the
// bucket's DenyNonSecureTransport statement applies to writers too.
func createBucketWriters(ctx *sdk.Context, input S3BucketInput, bucket *s3.Bucket, opts []sdk.ResourceOption) ([]*BucketWriterOutput, error) {
	var out []*BucketWriterOutput
	for _, writer := range input.Writers {
		resName := bucketWriterResourceName(input.Name, writer.Name)
		input.Log.Info(ctx.Context(), "configure writer %q (%v on %v) for s3 bucket %q", writer.Name, writer.Actions, writer.Prefixes, input.Name)

		user, err := iam.NewUser(ctx, resName, &iam.UserArgs{
			ForceDestroy: sdk.BoolPtr(true),
			Tags:         input.Tags,
		}, opts...)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to provision writer user %q for bucket %q", writer.Name, input.Name)
		}
		ctx.Export(toBucketWriterUserExport(input.Name, writer.Name), user.Name)

		policy, err := iam.NewUserPolicy(ctx, resName+"-policy", &iam.UserPolicyArgs{
			User: user.Name,
			Policy: bucket.Arn.ApplyT(func(bucketArn string) (string, error) {
				return bucketWriterPolicy(bucketArn, writer)
			}).(sdk.StringOutput),
		}, opts...)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to provision writer policy %q for bucket %q", writer.Name, input.Name)
		}

		// Rotation: the key's Pulumi name carries the writer's
		// accessKeyVersion, so bumping it makes Pulumi create the new key and
		// delete the old one in the same update. The exports keep their names,
		// so the consumer reads the new key on its next deploy.
		accessKeyName := bucketWriterAccessKeyResourceName(input.Name, writer)
		accessKey, err := iam.NewAccessKey(ctx, accessKeyName, &iam.AccessKeyArgs{
			User: user.Name,
		}, opts...)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to provision writer access key %q for bucket %q", writer.Name, input.Name)
		}
		ctx.Export(toBucketWriterAccessKeyIdExport(input.Name, writer.Name), accessKey.ID())
		ctx.Export(toBucketWriterAccessKeySecretExport(input.Name, writer.Name), sdk.ToSecret(accessKey.Secret))

		out = append(out, &BucketWriterOutput{Name: writer.Name, User: user, Policy: policy, AccessKey: accessKey})
	}
	return out, nil
}

// bucketWriterPolicy is the writer's inline policy: one statement, the
// writer's actions, one resource per prefix.
func bucketWriterPolicy(bucketArn string, writer aws.S3BucketWriter) (string, error) {
	resources := make([]string, 0, len(writer.Prefixes))
	for _, prefix := range writer.Prefixes {
		resources = append(resources, fmt.Sprintf("%s/%s*", bucketArn, prefix))
	}
	doc, err := json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{{
			"Sid":      "BucketWriterObjects",
			"Effect":   "Allow",
			"Action":   writer.Actions,
			"Resource": resources,
		}},
	})
	if err != nil {
		return "", err
	}
	return string(doc), nil
}

// validateBucketWriterUserNames fails when an auto-named writer user would
// exceed IAM's user name limit, which AWS would otherwise reject halfway
// through a provision.
func validateBucketWriterUserNames(bucketName string, writers []aws.S3BucketWriter) error {
	for _, writer := range writers {
		resName := bucketWriterResourceName(bucketName, writer.Name)
		if len(resName)+autoNameSuffixLen > iamUserNameMaxLen {
			return errors.Errorf("%s %q: writer %q: IAM user name %q plus its %d-character suffix exceeds %d characters; shorten the writer name",
				aws.ResourceTypeS3Bucket, bucketName, writer.Name, resName, autoNameSuffixLen, iamUserNameMaxLen)
		}
	}
	return nil
}

func bucketWriterResourceName(bucketName, writer string) string {
	return fmt.Sprintf("%s-writer-%s", bucketName, writer)
}

// bucketWriterAccessKeyResourceName is the Pulumi logical name of a writer's
// access key, versioned by the writer's accessKeyVersion. Unset or 1 keeps
// "<bucket>-writer-<name>-access-key", which every writer provisioned before
// the field existed is already called.
func bucketWriterAccessKeyResourceName(bucketName string, writer aws.S3BucketWriter) string {
	base := bucketWriterResourceName(bucketName, writer.Name) + "-access-key"
	return accessKeyResourceName(base, writer.AccessKeyVersion)
}

func toBucketWriterUserExport(bucketName, writer string) string {
	return fmt.Sprintf("%s-user", bucketWriterResourceName(bucketName, writer))
}

func toBucketWriterAccessKeyIdExport(bucketName, writer string) string {
	return fmt.Sprintf("%s-access-key-name", bucketWriterResourceName(bucketName, writer))
}

func toBucketWriterAccessKeySecretExport(bucketName, writer string) string {
	return fmt.Sprintf("%s-access-key-secret", bucketWriterResourceName(bucketName, writer))
}

// bucketWriterTplKeys are the placeholder keys a consumer reads a writer's
// key under: ${resource:<bucket>.<writer>-access-key} and .<writer>-secret-key.
func bucketWriterTplKeys(writer string) (accessKey, secretKey string) {
	return writer + "-access-key", writer + "-secret-key"
}
