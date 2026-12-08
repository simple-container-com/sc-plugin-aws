// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"regexp"
	"strings"

	"github.com/pkg/errors"

	"github.com/simple-container-com/api/pkg/api"
)

const ResourceTypeCloudTrailTrail = "aws-cloudtrail-trail"

// CloudTrail read/write filters. Management events accept
// All | WriteOnly | None; S3 data events accept All | ReadOnly | WriteOnly.
const (
	CloudTrailReadWriteAll       = "All"
	CloudTrailReadWriteReadOnly  = "ReadOnly"
	CloudTrailReadWriteWriteOnly = "WriteOnly"
	CloudTrailReadWriteNone      = "None"
)

// CloudTrailTrailDefaultRetentionDays is how long the log bucket keeps
// trail log files when logBucket.retentionDays is omitted.
const CloudTrailTrailDefaultRetentionDays = 365

// cloudTrailNameRe is CloudTrail's trail-name rule: 3-128 characters,
// letters, digits, '.', '_' and '-', starting and ending with a letter or
// digit, with no two adjacent separators
// (https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_CreateTrail.html).
var cloudTrailNameRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9]|[._-][A-Za-z0-9]){2,127}$`)

// s3BucketNameRe is a conservative S3 bucket-name check for s3DataEvents.
var s3BucketNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// CloudTrailTrailConfig provisions a CloudTrail trail together with a
// dedicated, private S3 bucket for its log files.
//
// Every boolean defaults to true when omitted (pointer = "unset"), so a bare
// declaration gives a multi-region trail with global service events and
// log-file validation, recording all management events.
type CloudTrailTrailConfig struct {
	AccountConfig `json:",inline" yaml:",inline"`
	// Name is the CloudTrail trail name. Defaults to `<resource>-<env>`.
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	// MultiRegion makes the trail record events from every region. Default true.
	MultiRegion *bool `json:"multiRegion,omitempty" yaml:"multiRegion,omitempty"`
	// IncludeGlobalServiceEvents records IAM/STS/CloudFront events. Default true.
	IncludeGlobalServiceEvents *bool `json:"includeGlobalServiceEvents,omitempty" yaml:"includeGlobalServiceEvents,omitempty"`
	// EnableLogFileValidation writes signed digest files. Default true.
	EnableLogFileValidation *bool `json:"enableLogFileValidation,omitempty" yaml:"enableLogFileValidation,omitempty"`
	// ManagementEvents selects which management events are recorded.
	ManagementEvents *CloudTrailManagementEvents `json:"managementEvents,omitempty" yaml:"managementEvents,omitempty"`
	// S3DataEvents records object-level (data) events for the listed buckets.
	S3DataEvents []CloudTrailS3DataEvents `json:"s3DataEvents,omitempty" yaml:"s3DataEvents,omitempty"`
	// LogBucket tunes the trail's own log bucket.
	LogBucket *CloudTrailLogBucket `json:"logBucket,omitempty" yaml:"logBucket,omitempty"`
	// KmsKeyArn, when set, encrypts log files with this KMS key (trail
	// KmsKeyId + bucket default encryption). The key policy must allow
	// cloudtrail.amazonaws.com to use it; SC does not manage the key.
	KmsKeyArn string `json:"kmsKeyArn,omitempty" yaml:"kmsKeyArn,omitempty"`
}

// CloudTrailManagementEvents selects management events.
type CloudTrailManagementEvents struct {
	// ReadWriteType is All (default), WriteOnly or None.
	ReadWriteType string `json:"readWriteType,omitempty" yaml:"readWriteType,omitempty"`
}

// CloudTrailS3DataEvents records S3 object-level events of one bucket.
type CloudTrailS3DataEvents struct {
	// Bucket is the bucket name (not ARN).
	Bucket string `json:"bucket" yaml:"bucket"`
	// ReadWriteType is All (default), ReadOnly or WriteOnly.
	ReadWriteType string `json:"readWriteType,omitempty" yaml:"readWriteType,omitempty"`
}

// CloudTrailLogBucket configures the trail's log bucket.
type CloudTrailLogBucket struct {
	// RetentionDays expires log files after this many days. Default 365.
	RetentionDays int `json:"retentionDays,omitempty" yaml:"retentionDays,omitempty"`
}

func boolDefaultTrue(b *bool) bool {
	return b == nil || *b
}

// IsMultiRegion reports multiRegion (default true).
func (c *CloudTrailTrailConfig) IsMultiRegion() bool { return boolDefaultTrue(c.MultiRegion) }

// IncludesGlobalServiceEvents reports includeGlobalServiceEvents (default true).
func (c *CloudTrailTrailConfig) IncludesGlobalServiceEvents() bool {
	return boolDefaultTrue(c.IncludeGlobalServiceEvents)
}

// LogFileValidationEnabled reports enableLogFileValidation (default true).
func (c *CloudTrailTrailConfig) LogFileValidationEnabled() bool {
	return boolDefaultTrue(c.EnableLogFileValidation)
}

// ManagementReadWriteType returns managementEvents.readWriteType (default All).
func (c *CloudTrailTrailConfig) ManagementReadWriteType() string {
	if c.ManagementEvents == nil || c.ManagementEvents.ReadWriteType == "" {
		return CloudTrailReadWriteAll
	}
	return c.ManagementEvents.ReadWriteType
}

// EffectiveReadWriteType returns readWriteType (default All).
func (e CloudTrailS3DataEvents) EffectiveReadWriteType() string {
	if e.ReadWriteType == "" {
		return CloudTrailReadWriteAll
	}
	return e.ReadWriteType
}

// RetentionDays returns logBucket.retentionDays (default 365).
func (c *CloudTrailTrailConfig) RetentionDays() int {
	if c.LogBucket == nil || c.LogBucket.RetentionDays == 0 {
		return CloudTrailTrailDefaultRetentionDays
	}
	return c.LogBucket.RetentionDays
}

// ValidateCloudTrailTrailName checks a trail name against CloudTrail's rules.
func ValidateCloudTrailTrailName(name string) error {
	if len(name) > 128 || !cloudTrailNameRe.MatchString(name) {
		return errors.Errorf("%s: trail name %q is invalid: 3-128 letters, digits, '.', '_' or '-', starting and ending with a letter or digit, with no two separators in a row", ResourceTypeCloudTrailTrail, name)
	}
	return nil
}

// Validate checks the config before any resource is created.
func (c *CloudTrailTrailConfig) Validate() error {
	if c.Name != "" {
		if err := ValidateCloudTrailTrailName(c.Name); err != nil {
			return err
		}
	}
	mgmt := c.ManagementReadWriteType()
	switch mgmt {
	case CloudTrailReadWriteAll, CloudTrailReadWriteWriteOnly, CloudTrailReadWriteNone:
	default:
		return errors.Errorf("%s: `managementEvents.readWriteType` %q must be one of All, WriteOnly, None", ResourceTypeCloudTrailTrail, mgmt)
	}
	seen := map[string]bool{}
	for i, de := range c.S3DataEvents {
		b := strings.TrimSpace(de.Bucket)
		if !s3BucketNameRe.MatchString(b) {
			return errors.Errorf("%s: `s3DataEvents[%d].bucket` %q is not a valid S3 bucket name (give the name, not an ARN)", ResourceTypeCloudTrailTrail, i, de.Bucket)
		}
		if seen[b] {
			return errors.Errorf("%s: `s3DataEvents[%d].bucket` %q is listed twice", ResourceTypeCloudTrailTrail, i, b)
		}
		seen[b] = true
		switch rw := de.EffectiveReadWriteType(); rw {
		case CloudTrailReadWriteAll, CloudTrailReadWriteReadOnly, CloudTrailReadWriteWriteOnly:
		default:
			return errors.Errorf("%s: `s3DataEvents[%d].readWriteType` %q must be one of All, ReadOnly, WriteOnly", ResourceTypeCloudTrailTrail, i, rw)
		}
	}
	if mgmt == CloudTrailReadWriteNone && len(c.S3DataEvents) == 0 {
		return errors.Errorf("%s: `managementEvents.readWriteType: None` with no `s3DataEvents` would record nothing", ResourceTypeCloudTrailTrail)
	}
	if c.LogBucket != nil && c.LogBucket.RetentionDays < 0 {
		return errors.Errorf("%s: `logBucket.retentionDays` must be positive, got %d", ResourceTypeCloudTrailTrail, c.LogBucket.RetentionDays)
	}
	if c.KmsKeyArn != "" && !strings.HasPrefix(c.KmsKeyArn, "arn:") {
		return errors.Errorf("%s: `kmsKeyArn` %q must be a KMS key ARN", ResourceTypeCloudTrailTrail, c.KmsKeyArn)
	}
	return nil
}

func ReadCloudTrailTrailConfig(config *api.Config) (api.Config, error) {
	return api.ConvertConfig(config, &CloudTrailTrailConfig{})
}
