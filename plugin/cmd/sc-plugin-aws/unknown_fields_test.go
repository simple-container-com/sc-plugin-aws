// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package main

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/simple-container-com/api/pkg/api"

	awsApi "github.com/simple-container-com/sc-plugin-aws/api"
)

// decodeResource runs the real decode path for an operator-authored resource
// config, through the same PluginFieldConfig envelope core sends.
func decodeResource(t *testing.T, typeName string, raw map[string]any) (any, error) {
	t.Helper()
	b, err := json.Marshal(&api.PluginFieldConfig{TypeName: typeName, Raw: raw})
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(b, &cfg))
	return decodeTypedConfig(typeName, requestInputs(t, cfg))
}

// A typo'd key on an operator-authored resource must STOP the deploy and name
// the key. `accessKeyVersion` has been
// silently dropped by a plugin that predated the field, so an access key the
// operator believed rotated was never rotated and nothing said so.
func TestDecodeTypedConfig_RejectsUnknownResourceFields(t *testing.T) {
	for _, tc := range []struct {
		name     string
		typeName string
		raw      map[string]any
		field    string
	}{
		{
			name:     "s3 bucket typo",
			typeName: awsApi.ResourceTypeS3Bucket,
			raw:      map[string]any{"name": "blog-media", "accessKeyVersionn": 3},
			field:    "accessKeyVersionn",
		},
		{
			name:     "ses smtp user typo",
			typeName: awsApi.ResourceTypeSesSmtpUser,
			raw:      map[string]any{"name": "mailer", "acessKeyVersion": 2},
			field:    "acessKeyVersion",
		},
		{
			name:     "ecr repository typo",
			typeName: awsApi.ResourceTypeEcrRepository,
			raw:      map[string]any{"name": "app", "inmutable": true},
			field:    "inmutable",
		},
		{
			name:     "aws-kms secrets provider typo",
			typeName: awsApi.SecretsProviderTypeAwsKms,
			raw:      map[string]any{"keyRotationEnabled": true, "keyAlais": "sc-secrets"},
			field:    "keyAlais",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeResource(t, tc.typeName, tc.raw)
			require.Error(t, err, "typo'd %q was accepted: the setting would be silently ignored", tc.field)
			require.ErrorContains(t, err, tc.field)
			// The operator has to be told what to do about it, not just that
			// something is wrong: a field can also be unknown because the
			// plugin is older than the field.
			require.ErrorContains(t, err, "upgrade the plugin")
		})
	}
}

// The envelope keys core merges into every plugin config's Inputs map are
// declared by no plugin config struct. Reporting them as typos would fail
// EVERY deploy, so they must be pruned before the check.
func TestDecodeTypedConfig_EnvelopeKeysAreNotUnknown(t *testing.T) {
	// A full envelope: PluginFieldConfig.MarshalJSON emits the populated typed
	// slots alongside Raw, which is exactly what a provisioned resource sends.
	b, err := json.Marshal(&api.PluginFieldConfig{
		TypeName: awsApi.ResourceTypeS3Bucket,
		Raw:      map[string]any{"name": "blog-media", "accessKeyVersion": 3},
	})
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(b, &cfg))
	// Add every envelope key explicitly, in case a given envelope omits some.
	for _, k := range pluginEnvelopeKeys {
		if _, ok := cfg[k]; !ok {
			cfg[k] = "aws"
		}
	}

	decoded, err := decodeTypedConfig(awsApi.ResourceTypeS3Bucket, requestInputs(t, cfg))
	require.NoError(t, err)
	require.Equal(t, 3, decoded.(*awsApi.S3Bucket).AccessKeyVersion)
	require.Equal(t, "blog-media", decoded.(*awsApi.S3Bucket).Name)
}

// Known fields must keep decoding: the check is validation-only and must not
// move a single applied value. This is the positive half of the rejection
// above — `accessKeyVersion` is precisely the field that was dropped.
func TestDecodeTypedConfig_KnownFieldsStillAccepted(t *testing.T) {
	decoded, err := decodeResource(t, awsApi.ResourceTypeS3Bucket, map[string]any{
		"name":             "blog-media",
		"accessKeyVersion": 3,
		"writers": []any{
			map[string]any{"name": "ci", "accessKeyVersion": 2},
		},
	})
	require.NoError(t, err)
	bucket := decoded.(*awsApi.S3Bucket)
	require.Equal(t, 3, bucket.AccessKeyVersion)
	require.Len(t, bucket.Writers, 1)
	require.Equal(t, 2, bucket.Writers[0].AccessKeyVersion)
}

// A typo nested inside a list element is the same silent drop as a top-level
// one, and is harder to spot by eye.
func TestDecodeTypedConfig_RejectsUnknownNestedFields(t *testing.T) {
	_, err := decodeResource(t, awsApi.ResourceTypeS3Bucket, map[string]any{
		"name": "blog-media",
		"writers": []any{
			map[string]any{"name": "ci", "accessKeyVerison": 2},
		},
	})
	require.Error(t, err, "typo'd writer field was accepted")
	require.ErrorContains(t, err, "accessKeyVerison")
}

// A shape error is not an unknown field. The check must stay silent about it
// so the real decoder reports the actual problem — otherwise every malformed
// value is misreported as a typo'd key.
func TestRejectUnknownFields_IgnoresShapeErrors(t *testing.T) {
	err := rejectUnknownFields[awsApi.CloudExtras]("cloudExtras", map[string]any{
		"enableHTTPS": "invalid",
	})
	require.NoError(t, err)
}

// Non-mappings carry no keys to check; the real decode reports the shape error.
func TestRejectUnknownFields_IgnoresNonMappings(t *testing.T) {
	require.NoError(t, rejectUnknownFields[awsApi.S3Bucket]("s3-bucket", nil))
	require.NoError(t, rejectUnknownFields[awsApi.S3Bucket]("s3-bucket", "scalar"))
	require.NoError(t, rejectUnknownFields[awsApi.S3Bucket]("s3-bucket", []any{"list"}))
}

// The operator's own client.yaml cloudExtras block IS hand-authored, so a typo
// there is checked even though the surrounding EcsFargateInput is not.
func TestDecodeTypedConfig_RejectsUnknownCloudExtrasFields(t *testing.T) {
	_, err := decodeTypedConfig(awsApi.TemplateTypeEcsFargate, requestInputs(t, map[string]any{
		"stackConfig": map[string]any{"cloudExtras": map[string]any{
			"enableHTTPS":  true,
			"enableHTTTPS": true,
		}},
	}))
	require.Error(t, err, "typo'd cloudExtras key was accepted")
	require.ErrorContains(t, err, "enableHTTTPS")
}

// Core-serialised TEMPLATE inputs deliberately stay lenient: core's linked AWS
// /api can predate this plugin, so a strict check there would break every
// deploy on any version skew instead of catching one operator's typo. This
// test pins that trade-off so nobody "fixes" it into an outage.
func TestDecodeTypedConfig_TemplateInputsStayLenient(t *testing.T) {
	for _, typeName := range []string{
		awsApi.TemplateTypeEcsFargate,
		awsApi.TemplateTypeAwsLambda,
		awsApi.TemplateTypeStaticWebsite,
	} {
		t.Run(typeName, func(t *testing.T) {
			_, err := decodeTypedConfig(typeName, requestInputs(t, map[string]any{
				"fieldFromANewerCoreThanThisPlugin": "ignored",
			}))
			require.NoError(t, err)
		})
	}
}
