// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"github.com/simple-container-com/api/pkg/clouds/pulumi/api"
	"github.com/simple-container-com/sc-plugin-aws/api"
)

func init() {
	api.RegisterInitStateStore(aws.ProviderType, InitStateStore)
	api.RegisterProvider(aws.ProviderType, Provider)

	api.RegisterResources(map[string]api.ProvisionFunc{
		aws.ResourceTypeS3Bucket:                 S3Bucket,
		aws.SecretsProviderTypeAwsKms:            KmsKeySecretsProvider,
		aws.TemplateTypeEcsFargate:               EcsFargate,
		aws.TemplateTypeAwsLambda:                Lambda,
		aws.TemplateTypeStaticWebsite:            StaticWebsite,
		aws.ResourceTypeRdsPostgres:              RdsPostgres,
		aws.ResourceTypeRdsMysql:                 RdsMysql,
		aws.ResourceTypeEcrRepository:            EcrRepository,
		aws.ResourceTypeCloudTrailSecurityAlerts: CloudTrailSecurityAlerts,
		aws.ResourceTypeCloudTrailTrail:          CloudTrailTrail,
		aws.ResourceTypeSesSmtpUser:              SesSmtpUser,
		aws.ResourceTypeSesConfigurationSet:      SesConfigurationSet,
	})
	api.RegisterComputeProcessor(map[string]api.ComputeProcessorFunc{
		aws.ResourceTypeS3Bucket:            S3BucketComputeProcessor,
		aws.ResourceTypeRdsPostgres:         RdsPostgresComputeProcessor,
		aws.ResourceTypeRdsMysql:            RdsMysqlComputeProcessor,
		aws.ResourceTypeSesSmtpUser:         SesSmtpUserComputeProcessor,
		aws.ResourceTypeSesConfigurationSet: SesConfigurationSetComputeProcessor,
	})
}
