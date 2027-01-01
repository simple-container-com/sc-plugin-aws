// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"regexp"
	"slices"
	"strings"

	"github.com/pkg/errors"

	"github.com/simple-container-com/api/pkg/api"
)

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
	// Writers are extra IAM users, each with its own access key and an inline
	// policy that allows only the listed object actions under the listed key
	// prefixes. The bucket user above holds s3:* on the whole bucket; a writer
	// cannot list the bucket, change its policy or touch an object outside its
	// prefixes, so it is the credential to hand to a service that only stores
	// its own objects. A consumer reads a writer's key only explicitly, as
	// ${resource:<bucket>.<writer>-access-key} / .<writer>-secret-key; it is
	// never added to the S3_* env vars.
	Writers []S3BucketWriter `json:"writers,omitempty" yaml:"writers,omitempty"`
}

// S3BucketWriter is one prefix-scoped writer of an s3-bucket.
type S3BucketWriter struct {
	// Name identifies the writer within its bucket: lowercase letters, digits
	// and hyphens. It names the IAM user and the consumer placeholders.
	Name string `json:"name" yaml:"name"`
	// Actions are object actions from S3BucketWriterActions.
	Actions []string `json:"actions" yaml:"actions"`
	// Prefixes are key prefixes, each ending in "/"; the policy covers
	// arn:aws:s3:::<bucket>/<prefix>* for each.
	Prefixes []string `json:"prefixes" yaml:"prefixes"`
	// AccessKeyVersion rotates this writer's IAM access key, exactly as
	// S3Bucket.AccessKeyVersion does for the bucket user. 0 (unset) and 1 keep
	// the original key (Pulumi resource "<bucket>-writer-<name>-access-key");
	// N >= 2 names it "...-access-key-v<N>", so bumping the number makes the
	// next provision create a new key and delete the previous one. The exports
	// are unchanged, so a consumer picks the new key up on its own next deploy
	// and fails with InvalidAccessKeyId in between.
	AccessKeyVersion int `json:"accessKeyVersion,omitempty" yaml:"accessKeyVersion,omitempty"`
}

// S3BucketWriterActions are the only actions a writer may be granted. All are
// object-level; bucket-level actions (s3:ListBucket, s3:PutBucketPolicy, ...)
// are deliberately not grantable through a writer.
var S3BucketWriterActions = []string{"s3:PutObject", "s3:DeleteObject", "s3:GetObject"}

var s3BucketWriterNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// ValidateWriters rejects a writer config that would grant more than it says
// or could not be consumed unambiguously. It runs before any resource is
// created.
func (b *S3Bucket) ValidateWriters() error {
	names := map[string]bool{}
	for i, w := range b.Writers {
		if !s3BucketWriterNameRe.MatchString(w.Name) {
			return errors.Errorf("%s: `writers[%d].name` (%q) must contain only lowercase letters, digits and hyphens, and start and end with a letter or digit",
				ResourceTypeS3Bucket, i, w.Name)
		}
		if names[w.Name] {
			return errors.Errorf("%s: writer %q is declared twice", ResourceTypeS3Bucket, w.Name)
		}
		names[w.Name] = true

		if w.AccessKeyVersion < 0 {
			return errors.Errorf("%s: writer %q: `accessKeyVersion` must not be negative, got %d", ResourceTypeS3Bucket, w.Name, w.AccessKeyVersion)
		}

		if len(w.Actions) == 0 {
			return errors.Errorf("%s: writer %q: `actions` must list at least one of %s", ResourceTypeS3Bucket, w.Name, strings.Join(S3BucketWriterActions, ", "))
		}
		seenActions := map[string]bool{}
		for _, action := range w.Actions {
			if !slices.Contains(S3BucketWriterActions, action) {
				return errors.Errorf("%s: writer %q: action %q is not allowed; use only %s", ResourceTypeS3Bucket, w.Name, action, strings.Join(S3BucketWriterActions, ", "))
			}
			if seenActions[action] {
				return errors.Errorf("%s: writer %q: action %q is listed twice", ResourceTypeS3Bucket, w.Name, action)
			}
			seenActions[action] = true
		}

		if len(w.Prefixes) == 0 {
			return errors.Errorf("%s: writer %q: `prefixes` must list at least one key prefix; a writer never covers the whole bucket", ResourceTypeS3Bucket, w.Name)
		}
		seenPrefixes := map[string]bool{}
		for _, prefix := range w.Prefixes {
			if err := validateS3BucketWriterPrefix(w.Name, prefix); err != nil {
				return err
			}
			if seenPrefixes[prefix] {
				return errors.Errorf("%s: writer %q: prefix %q is listed twice", ResourceTypeS3Bucket, w.Name, prefix)
			}
			seenPrefixes[prefix] = true
		}
	}
	return nil
}

// validateS3BucketWriterPrefix requires a plain key prefix ending in "/". The
// trailing slash keeps "profiles/" from also granting "profiles-old/..."; "*"
// and "?" are IAM wildcards and "$" starts an IAM policy variable, any of
// which would widen the grant beyond the prefix as written.
func validateS3BucketWriterPrefix(writer, prefix string) error {
	switch {
	case prefix == "" || prefix == "/":
		return errors.Errorf("%s: writer %q: a prefix must not be empty or \"/\"", ResourceTypeS3Bucket, writer)
	case strings.HasPrefix(prefix, "/"):
		return errors.Errorf("%s: writer %q: prefix %q must not start with \"/\" (S3 keys have no leading slash)", ResourceTypeS3Bucket, writer, prefix)
	case !strings.HasSuffix(prefix, "/"):
		return errors.Errorf("%s: writer %q: prefix %q must end with \"/\"", ResourceTypeS3Bucket, writer, prefix)
	case strings.ContainsAny(prefix, "*?$"):
		return errors.Errorf("%s: writer %q: prefix %q must not contain \"*\", \"?\" or \"$\"", ResourceTypeS3Bucket, writer, prefix)
	}
	return nil
}

func S3BucketReadConfig(config *api.Config) (api.Config, error) {
	return api.ConvertConfig(config, &S3Bucket{})
}
