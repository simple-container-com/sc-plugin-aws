// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/simple-container-com/api/pkg/api"
)

func TestS3BucketWritersDecode(t *testing.T) {
	res, err := S3BucketReadConfig(&api.Config{Config: map[string]any{
		"name": "logos",
		"writers": []any{map[string]any{
			"name":     "app-images",
			"actions":  []any{"s3:PutObject", "s3:DeleteObject"},
			"prefixes": []any{"profiles/", "accounts/"},
		}},
	}})
	require.NoError(t, err)
	bucket := res.Config.(*S3Bucket)
	require.Equal(t, []S3BucketWriter{{
		Name:     "app-images",
		Actions:  []string{"s3:PutObject", "s3:DeleteObject"},
		Prefixes: []string{"profiles/", "accounts/"},
	}}, bucket.Writers)
	require.NoError(t, bucket.ValidateWriters())
}

func TestS3BucketValidateWriters(t *testing.T) {
	valid := func() S3BucketWriter {
		return S3BucketWriter{Name: "app-images", Actions: []string{"s3:PutObject"}, Prefixes: []string{"profiles/"}}
	}
	with := func(change func(*S3BucketWriter)) []S3BucketWriter {
		w := valid()
		change(&w)
		return []S3BucketWriter{w}
	}
	for name, tc := range map[string]struct {
		writers []S3BucketWriter
		wantErr string
	}{
		"no writers":           {nil, ""},
		"valid":                {[]S3BucketWriter{valid()}, ""},
		"all allowed actions":  {with(func(w *S3BucketWriter) { w.Actions = []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject"} }), ""},
		"nested prefix":        {with(func(w *S3BucketWriter) { w.Prefixes = []string{"media/avatars/"} }), ""},
		"empty name":           {with(func(w *S3BucketWriter) { w.Name = "" }), "writers[0].name"},
		"uppercase name":       {with(func(w *S3BucketWriter) { w.Name = "AppImages" }), "writers[0].name"},
		"trailing hyphen name": {with(func(w *S3BucketWriter) { w.Name = "app-" }), "writers[0].name"},
		"duplicate name":       {[]S3BucketWriter{valid(), valid()}, "declared twice"},
		"no actions":           {with(func(w *S3BucketWriter) { w.Actions = nil }), "at least one of"},
		"wildcard action":      {with(func(w *S3BucketWriter) { w.Actions = []string{"s3:*"} }), "not allowed"},
		"bucket-level action":  {with(func(w *S3BucketWriter) { w.Actions = []string{"s3:ListBucket"} }), "not allowed"},
		"policy action":        {with(func(w *S3BucketWriter) { w.Actions = []string{"s3:PutBucketPolicy"} }), "not allowed"},
		"duplicate action":     {with(func(w *S3BucketWriter) { w.Actions = []string{"s3:PutObject", "s3:PutObject"} }), "listed twice"},
		"no prefixes":          {with(func(w *S3BucketWriter) { w.Prefixes = nil }), "at least one key prefix"},
		"empty prefix":         {with(func(w *S3BucketWriter) { w.Prefixes = []string{""} }), "must not be empty"},
		"root prefix":          {with(func(w *S3BucketWriter) { w.Prefixes = []string{"/"} }), "must not be empty"},
		"leading slash":        {with(func(w *S3BucketWriter) { w.Prefixes = []string{"/profiles/"} }), "must not start"},
		"no trailing slash":    {with(func(w *S3BucketWriter) { w.Prefixes = []string{"profiles"} }), "must end with"},
		"star":                 {with(func(w *S3BucketWriter) { w.Prefixes = []string{"*/"} }), "must not contain"},
		"question mark":        {with(func(w *S3BucketWriter) { w.Prefixes = []string{"p?/"} }), "must not contain"},
		"policy variable":      {with(func(w *S3BucketWriter) { w.Prefixes = []string{"${aws:username}/"} }), "must not contain"},
		"duplicate prefix":     {with(func(w *S3BucketWriter) { w.Prefixes = []string{"profiles/", "profiles/"} }), "listed twice"},
	} {
		t.Run(name, func(t *testing.T) {
			err := (&S3Bucket{Writers: tc.writers}).ValidateWriters()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestS3BucketWriterAccessKeyVersion(t *testing.T) {
	res, err := S3BucketReadConfig(&api.Config{Config: map[string]any{
		"name": "logos",
		"writers": []any{
			map[string]any{"name": "app-images", "actions": []any{"s3:PutObject"}, "prefixes": []any{"profiles/"}},
			map[string]any{"name": "backups", "actions": []any{"s3:PutObject"}, "prefixes": []any{"db/"}, "accessKeyVersion": 2},
		},
	}})
	require.NoError(t, err)
	bucket := res.Config.(*S3Bucket)
	require.Equal(t, 0, bucket.Writers[0].AccessKeyVersion, "unset stays 0 (original key)")
	require.Equal(t, 2, bucket.Writers[1].AccessKeyVersion)
	require.NoError(t, bucket.ValidateWriters())

	// Per-writer, so rotating one writer does not touch its siblings, and a
	// negative version is rejected instead of reading as "rotate" and doing
	// nothing.
	bad := &S3Bucket{Writers: []S3BucketWriter{{
		Name: "app-images", Actions: []string{"s3:PutObject"}, Prefixes: []string{"profiles/"}, AccessKeyVersion: -1,
	}}}
	require.ErrorContains(t, bad.ValidateWriters(), "accessKeyVersion")
}
