// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/simple-container-com/api/pkg/api"
	scpluginv1 "github.com/simple-container-com/api/pkg/plugin/proto/v1"

	awsApi "github.com/simple-container-com/sc-plugin-aws/api"
)

func TestCloudTrailTrail_AdvertisedAndDispatched(t *testing.T) {
	resp, err := (&awsPlugin{}).Schema(context.Background(), &scpluginv1.SchemaRequest{})
	require.NoError(t, err)
	require.Contains(t, resp.GetResourceTypes(), awsApi.ResourceTypeCloudTrailTrail)
	require.Contains(t, provisionDispatch, awsApi.ResourceTypeCloudTrailTrail)
	// Nothing consumes a trail through uses:, so no compute processor.
	require.NotContains(t, computeDispatch, awsApi.ResourceTypeCloudTrailTrail)
}

func TestDecodeTypedConfig_CloudTrailTrail(t *testing.T) {
	creds := `{"account":"645119433725","accessKey":"x","secretAccessKey":"y","region":"eu-central-1"}`
	raw, err := json.Marshal(&api.PluginFieldConfig{
		TypeName:    awsApi.ResourceTypeCloudTrailTrail,
		Credentials: creds,
		Raw: map[string]any{
			"multiRegion":      false,
			"managementEvents": map[string]any{"readWriteType": "WriteOnly"},
			"s3DataEvents":     []any{map[string]any{"bucket": "blog-media", "readWriteType": "WriteOnly"}},
			"logBucket":        map[string]any{"retentionDays": 30},
		},
	})
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(raw, &cfg))

	decoded, err := decodeTypedConfig(awsApi.ResourceTypeCloudTrailTrail, requestInputs(t, cfg))
	require.NoError(t, err)
	in := decoded.(*awsApi.CloudTrailTrailConfig)
	require.False(t, in.IsMultiRegion())
	require.True(t, in.LogFileValidationEnabled(), "unset booleans default to true")
	require.Equal(t, "WriteOnly", in.ManagementReadWriteType())
	require.Equal(t, []awsApi.CloudTrailS3DataEvents{{Bucket: "blog-media", ReadWriteType: "WriteOnly"}}, in.S3DataEvents)
	require.Equal(t, 30, in.RetentionDays())
	require.Equal(t, creds, in.CredentialsValue())
	require.NoError(t, in.Validate())
}
