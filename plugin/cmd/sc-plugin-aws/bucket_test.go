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

func TestDecodeTypedConfig_S3BucketAccessKeyVersion(t *testing.T) {
	raw, err := json.Marshal(&api.PluginFieldConfig{
		TypeName: awsApi.ResourceTypeS3Bucket,
		Raw:      map[string]any{"name": "blog-media", "accessKeyVersion": 3},
	})
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(raw, &cfg))

	decoded, err := decodeTypedConfig(awsApi.ResourceTypeS3Bucket, requestInputs(t, cfg))
	require.NoError(t, err)
	require.Equal(t, 3, decoded.(*awsApi.S3Bucket).AccessKeyVersion)
}
