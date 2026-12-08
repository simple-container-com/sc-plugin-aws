// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"testing"

	. "github.com/onsi/gomega"

	"github.com/simple-container-com/api/pkg/api"
)

func TestReadCloudTrailTrailConfig(t *testing.T) {
	RegisterTestingT(t)

	res, err := ReadCloudTrailTrailConfig(&api.Config{Config: map[string]any{
		"credentials":                "${auth:aws}",
		"account":                    "645119433725",
		"name":                       "account-trail",
		"multiRegion":                false,
		"includeGlobalServiceEvents": false,
		"enableLogFileValidation":    false,
		"managementEvents":           map[string]any{"readWriteType": "WriteOnly"},
		"s3DataEvents": []any{
			map[string]any{"bucket": "blog-media"},
			map[string]any{"bucket": "blog-backups", "readWriteType": "ReadOnly"},
		},
		"logBucket": map[string]any{"retentionDays": 90},
		"kmsKeyArn": "arn:aws:kms:eu-central-1:645119433725:key/abc",
	}})
	Expect(err).ToNot(HaveOccurred())
	cfg, ok := res.Config.(*CloudTrailTrailConfig)
	Expect(ok).To(BeTrue())
	Expect(cfg.Account).To(Equal("645119433725"))
	Expect(cfg.CredentialsValue()).To(Equal("${auth:aws}"))
	Expect(cfg.Name).To(Equal("account-trail"))
	Expect(cfg.IsMultiRegion()).To(BeFalse())
	Expect(cfg.IncludesGlobalServiceEvents()).To(BeFalse())
	Expect(cfg.LogFileValidationEnabled()).To(BeFalse())
	Expect(cfg.ManagementReadWriteType()).To(Equal("WriteOnly"))
	Expect(cfg.S3DataEvents).To(HaveLen(2))
	Expect(cfg.S3DataEvents[0].EffectiveReadWriteType()).To(Equal("All"))
	Expect(cfg.S3DataEvents[1].EffectiveReadWriteType()).To(Equal("ReadOnly"))
	Expect(cfg.RetentionDays()).To(Equal(90))
	Expect(cfg.KmsKeyArn).To(Equal("arn:aws:kms:eu-central-1:645119433725:key/abc"))
	Expect(cfg.Validate()).To(Succeed())
}

func TestCloudTrailTrailDefaults(t *testing.T) {
	RegisterTestingT(t)

	res, err := ReadCloudTrailTrailConfig(&api.Config{Config: map[string]any{}})
	Expect(err).ToNot(HaveOccurred())
	cfg := res.Config.(*CloudTrailTrailConfig)
	Expect(cfg.IsMultiRegion()).To(BeTrue())
	Expect(cfg.IncludesGlobalServiceEvents()).To(BeTrue())
	Expect(cfg.LogFileValidationEnabled()).To(BeTrue())
	Expect(cfg.ManagementReadWriteType()).To(Equal("All"))
	Expect(cfg.RetentionDays()).To(Equal(365))
	Expect(cfg.KmsKeyArn).To(BeEmpty())
	Expect(cfg.Validate()).To(Succeed())
}

func TestCloudTrailTrailValidate(t *testing.T) {
	RegisterTestingT(t)

	for _, rw := range []string{"All", "WriteOnly", "None"} {
		c := &CloudTrailTrailConfig{ManagementEvents: &CloudTrailManagementEvents{ReadWriteType: rw}, S3DataEvents: []CloudTrailS3DataEvents{{Bucket: "b-1"}}}
		Expect(c.Validate()).To(Succeed(), rw)
	}
	for _, rw := range []string{"ReadOnly", "all", "Both"} {
		c := &CloudTrailTrailConfig{ManagementEvents: &CloudTrailManagementEvents{ReadWriteType: rw}}
		Expect(c.Validate()).To(MatchError(ContainSubstring("managementEvents.readWriteType")), rw)
	}
	for _, rw := range []string{"None", "readonly"} {
		c := &CloudTrailTrailConfig{S3DataEvents: []CloudTrailS3DataEvents{{Bucket: "b-1", ReadWriteType: rw}}}
		Expect(c.Validate()).To(MatchError(ContainSubstring("s3DataEvents[0].readWriteType")), rw)
	}
	for _, b := range []string{"", "arn:aws:s3:::b", "Upper", "b/prefix", "ab"} {
		c := &CloudTrailTrailConfig{S3DataEvents: []CloudTrailS3DataEvents{{Bucket: b}}}
		Expect(c.Validate()).To(MatchError(ContainSubstring("s3DataEvents[0].bucket")), b)
	}
	Expect((&CloudTrailTrailConfig{S3DataEvents: []CloudTrailS3DataEvents{{Bucket: "b-1"}, {Bucket: "b-1"}}}).Validate()).
		To(MatchError(ContainSubstring("listed twice")))
	Expect((&CloudTrailTrailConfig{ManagementEvents: &CloudTrailManagementEvents{ReadWriteType: "None"}}).Validate()).
		To(MatchError(ContainSubstring("record nothing")))
	Expect((&CloudTrailTrailConfig{LogBucket: &CloudTrailLogBucket{RetentionDays: -1}}).Validate()).
		To(MatchError(ContainSubstring("retentionDays")))
	Expect((&CloudTrailTrailConfig{KmsKeyArn: "alias/foo"}).Validate()).To(MatchError(ContainSubstring("kmsKeyArn")))

	for _, n := range []string{"account-trail", "Org.Audit_1", "abc"} {
		Expect(ValidateCloudTrailTrailName(n)).To(Succeed(), n)
	}
	long := ""
	for len(long) < 129 {
		long += "a"
	}
	for _, n := range []string{"ab", "my--trail", "a_-b", "-trail", "trail-", "tr ail", long} {
		Expect(ValidateCloudTrailTrailName(n)).ToNot(Succeed(), n)
	}
}
