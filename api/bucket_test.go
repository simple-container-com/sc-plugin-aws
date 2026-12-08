// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"testing"

	. "github.com/onsi/gomega"

	"github.com/simple-container-com/api/pkg/api"
)

func TestS3BucketAccessKeyVersion(t *testing.T) {
	RegisterTestingT(t)

	res, err := S3BucketReadConfig(&api.Config{Config: map[string]any{"name": "blog-media"}})
	Expect(err).ToNot(HaveOccurred())
	Expect(res.Config.(*S3Bucket).AccessKeyVersion).To(Equal(0), "unset stays 0 (original key)")

	res, err = S3BucketReadConfig(&api.Config{Config: map[string]any{"name": "blog-media", "accessKeyVersion": 2}})
	Expect(err).ToNot(HaveOccurred())
	Expect(res.Config.(*S3Bucket).AccessKeyVersion).To(Equal(2))
}
