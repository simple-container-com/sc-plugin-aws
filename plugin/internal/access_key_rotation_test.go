// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/simple-container-com/api/pkg/api"
	awsApi "github.com/simple-container-com/sc-plugin-aws/api"
)

// Every access key this plugin provisions is renamed through
// accessKeyResourceName, because renaming the Pulumi resource is the whole
// rotation mechanism: the new key is created and the old one deleted in the
// same update. Versions 0 and 1 MUST be byte-for-byte the pre-rotation name,
// or adding the field would silently replace the key of every stack that
// never asked for a rotation.
func TestAccessKeyResourceName(t *testing.T) {
	require.Equal(t, "base", accessKeyResourceName("base", 0))
	require.Equal(t, "base", accessKeyResourceName("base", 1))
	require.Equal(t, "base-v2", accessKeyResourceName("base", 2))
	require.Equal(t, "base-v17", accessKeyResourceName("base", 17))
}

func TestSesSmtpAccessKeyResourceName(t *testing.T) {
	for _, version := range []int{0, 1} {
		require.Equal(t, "mautic-ses--prod-ses-smtp-access-key",
			sesSmtpAccessKeyResourceName("mautic-ses--prod", version), "version %d", version)
	}
	require.Equal(t, "mautic-ses--prod-ses-smtp-access-key-v2", sesSmtpAccessKeyResourceName("mautic-ses--prod", 2))
}

func TestBucketWriterAccessKeyResourceName(t *testing.T) {
	writer := func(version int) awsApi.S3BucketWriter {
		return awsApi.S3BucketWriter{Name: "app-images", AccessKeyVersion: version}
	}
	for _, version := range []int{0, 1} {
		require.Equal(t, "logos--prod-writer-app-images-access-key",
			bucketWriterAccessKeyResourceName("logos--prod", writer(version)), "version %d", version)
	}
	require.Equal(t, "logos--prod-writer-app-images-access-key-v2",
		bucketWriterAccessKeyResourceName("logos--prod", writer(2)))
}

func TestSesSmtpUser_AccessKeyVersionRotatesKeyAndKeepsExports(t *testing.T) {
	cfg := func(version int) *awsApi.SesSmtpUser {
		return &awsApi.SesSmtpUser{
			AccountConfig: awsApi.AccountConfig{
				Account:     "645119433725",
				Credentials: api.Credentials{Credentials: `{"region":"eu-central-1","accessKey":"x","secretAccessKey":"y"}`},
			},
			Identities:       []string{"innmind.com"},
			AccessKeyVersion: version,
		}
	}

	for _, version := range []int{0, 1} {
		_, _, mocks := runSesSmtpUser(t, cfg(version))
		require.Equal(t, []string{"mautic-ses--prod-ses-smtp-access-key"},
			mocks.names["aws:iam/accessKey:AccessKey"], "version %d must not rename the key", version)
	}

	values, secrets, mocks := runSesSmtpUser(t, cfg(2))
	// Exactly one key, under the versioned name: Pulumi creates it and deletes
	// the unversioned resource in the same update.
	require.Equal(t, []string{"mautic-ses--prod-ses-smtp-access-key-v2"}, mocks.names["aws:iam/accessKey:AccessKey"])
	// The IAM user is NOT renamed - rotating a key must not recreate the user,
	// or the SMTP username would change for reasons unrelated to the rotation.
	require.Equal(t, []string{"mautic-ses--prod-ses-smtp-user"}, mocks.names["aws:iam/user:User"])
	// Export names are unchanged, so the consumer's SMTP_*_PASSWORD follows
	// the new key on its next deploy without a config change.
	require.Equal(t, "AKIAEXAMPLE", values["mautic-ses--prod-ses-smtp-username"])
	require.Equal(t, "provider-derived", values["mautic-ses--prod-ses-smtp-password"])
	require.True(t, secrets["mautic-ses--prod-ses-smtp-password"])
}

func TestS3Bucket_WriterAccessKeyVersionRotatesOnlyThatWriter(t *testing.T) {
	rotated := awsApi.S3BucketWriter{
		Name:             "backups",
		Actions:          []string{"s3:PutObject"},
		Prefixes:         []string{"db/"},
		AccessKeyVersion: 2,
	}
	values, mocks, err := runS3BucketWithWriters(t, "logos", &awsApi.S3Bucket{
		Writers: []awsApi.S3BucketWriter{appImagesWriter, rotated},
	})
	require.NoError(t, err)

	// Only the rotated writer's key is renamed. The sibling writer's key and
	// the bucket user's key keep their names, so one writer's rotation does
	// not take the others' consumers down with it.
	require.ElementsMatch(t, []string{
		"logos--prod-access-key",
		"logos--prod-writer-app-images-access-key",
		"logos--prod-writer-backups-access-key-v2",
	}, mocks.names[tokIamAccessKey])
	// No IAM user is renamed by a key rotation.
	require.ElementsMatch(t, []string{
		"logos--prod-user", "logos--prod-writer-app-images", "logos--prod-writer-backups",
	}, mocks.names[tokIamUser])

	// Exports keep their names for both writers.
	require.Equal(t, "AKIA-logos--prod-writer-backups-access-key-v2",
		values[toBucketWriterAccessKeyIdExport("logos--prod", "backups")])
	require.Equal(t, "secret-of-logos--prod-writer-backups-access-key-v2",
		values[toBucketWriterAccessKeySecretExport("logos--prod", "backups")])
	require.Equal(t, "AKIA-logos--prod-writer-app-images-access-key",
		values[toBucketWriterAccessKeyIdExport("logos--prod", "app-images")])
}
