// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import "github.com/simple-container-com/api/pkg/api"

const ResourceTypeS3Bucket = "s3-bucket"

type S3Bucket struct {
	AccountConfig         `json:",inline" yaml:",inline"`
	*api.StaticSiteConfig `json:",inline,omitempty" yaml:",inline,omitempty"`
	Name                  string `json:"name,omitempty" yaml:"name,omitempty"`
	AllowOnlyHttps        bool   `json:"allowOnlyHttps" yaml:"allowOnlyHttps"`
	// AccessKeyVersion rotates the bucket user's IAM access key. 0 (unset)
	// and 1 keep the original key (Pulumi resource "<name>-access-key");
	// N >= 2 names it "<name>-access-key-v<N>", so bumping the number makes
	// the next provision create a new key and delete the previous one.
	AccessKeyVersion int `json:"accessKeyVersion,omitempty" yaml:"accessKeyVersion,omitempty"`
}

func S3BucketReadConfig(config *api.Config) (api.Config, error) {
	return api.ConvertConfig(config, &S3Bucket{})
}
