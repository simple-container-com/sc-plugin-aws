// SPDX-License-Identifier: MIT
// Copyright (c) Simple Container

package aws

import (
	"fmt"
	"strconv"
	"time"

	"github.com/compose-spec/compose-go/types"
	"github.com/pkg/errors"
	"github.com/samber/lo"
	"github.com/simple-container-com/api/pkg/api"
	"github.com/simple-container-com/api/pkg/clouds/compose"
)

const (
	TemplateTypeEcsFargate = "ecs-fargate"
)

type EcsFargateConfig struct {
	// AccountConfig already carries an embedded `api.Credentials`
	// via its own inline embed (see auth.go). Including BOTH here
	// produced two struct fields with the yaml tag "credentials",
	// which yaml.v3's decoder rejects as `duplicated key 'credentials'`
	// — fatal panic in `decodeInputsAs` on the plugin bus the first
	// time an ecs-fargate stack decodes through it (fleet-wide outage
	// 2026-10-30, forge-baas `baas-meeting`/`browse` builds). The
	// in-tree deploy path never stressed this because it didn't
	// yaml-round-trip the struct the same way; the plugin bus does.
	AccountConfig      `json:",inline" yaml:",inline"`
	Cpu                int    `json:"cpu" yaml:"cpu"`
	Memory             int    `json:"memory" yaml:"memory"`
	EphemeralStorageGB int    `json:"ephemeralStorageGB" yaml:"ephemeralStorageGB"`
	Version            string `json:"version" yaml:"version"`
}

type EcsFargateProbe struct {
	Command             []string     `json:"command" yaml:"command"`
	HttpGet             ProbeHttpGet `json:"httpGet" yaml:"httpGet"`
	InitialDelaySeconds int          `json:"initialDelaySeconds" yaml:"initialDelaySeconds"`
	TimeoutSeconds      int          `json:"timeoutSeconds" yaml:"timeoutSeconds"`
	IntervalSeconds     int          `json:"intervalSeconds" yaml:"intervalSeconds"`
	Retries             int          `json:"retries" yaml:"retries"`
}

type EcsFargateResources struct {
	Limits   map[string]string `json:"limits" yaml:"limits"`
	Requests map[string]string `json:"requests" yaml:"requests"`
}

type ProbeHttpGet struct {
	Path             string `json:"path" yaml:"path"`
	Port             int    `json:"port" yaml:"port"`
	SuccessCodes     string `json:"successCodes" yaml:"successCodes"`
	HealthyThreshold int    `json:"healthyThreshold" yaml:"healthyThreshold"`
}

type EcsFargateContainer struct {
	Name          string                 `json:"name" yaml:"name"`
	Image         api.ContainerImage     `json:"image" yaml:"image"`
	Env           map[string]string      `json:"env" yaml:"env"`
	Secrets       map[string]string      `json:"secrets" yaml:"secrets"`
	Port          int                    `json:"port" yaml:"port"`
	LivenessProbe EcsFargateProbe        `json:"livenessProbe" yaml:"livenessProbe"`
	StartupProbe  EcsFargateProbe        `json:"startupProbe" yaml:"startupProbe"`
	MountPoints   []EcsFargateMountPoint `json:"mountPoints" yaml:"mountPoints"`
	Cpu           int                    `json:"cpu" yaml:"cpu"`
	Memory        int                    `json:"memory" yaml:"memory"`
	DependsOn     []EcsFargateDependsOn  `json:"dependsOn" yaml:"dependsOn"`
}

type EcsFargateVolume struct {
	Name string `json:"name" yaml:"name"`
}

// EcsFargateMountPoint crosses the SC core -> plugin bus (JSON-encoded by
// core, decoded by the plugin), so it needs explicit json and yaml tags:
// without them JSON emitted "ContainerPath"/"SourceVolume" while yaml.v3
// looked for "containerpath"/"sourcevolume", and every mount point arrived
// empty.
type EcsFargateMountPoint struct {
	ContainerPath string `json:"containerPath" yaml:"containerPath" pulumi:"containerPath"`
	ReadOnly      bool   `json:"readOnly" yaml:"readOnly" pulumi:"readOnly"`
	SourceVolume  string `json:"sourceVolume" yaml:"sourceVolume" pulumi:"sourceVolume"`
}

type EcsFargateScale struct {
	Min int `json:"min" yaml:"min"`
	Max int `json:"max" yaml:"max"`

	Policies []EcsFargateScalePolicy `json:"policy" yaml:"policy"`
	Update   FargateRollingUpdate    `json:"update" yaml:"update"`
}

type FargateRollingUpdate struct {
	MinHealthyPercent int `json:"minHealthyPercent" yaml:"minHealthyPercent"`
	MaxPercent        int `json:"maxPercent" yaml:"maxPercent"`
}

type EcsFargateScalePolicyType string

const (
	ScaleCpu    EcsFargateScalePolicyType = "cpu"
	ScaleMemory EcsFargateScalePolicyType = "memory"
)

type EcsFargateScalePolicy struct {
	Type             EcsFargateScalePolicyType `json:"type" yaml:"type"`
	TargetValue      int                       `yaml:"targetValue" json:"targetValue"`
	ScaleInCooldown  int                       `json:"scaleInCooldown" yaml:"scaleInCooldown"`
	ScaleOutCooldown int                       `json:"scaleOutCooldown" yaml:"scaleOutCooldown"`
}

type EcsFargateInput struct {
	TemplateConfig   `json:"templateConfig" yaml:"templateConfig"`
	Scale            EcsFargateScale                     `json:"scale" yaml:"scale"`
	Containers       []EcsFargateContainer               `json:"containers" yaml:"containers"`
	IngressContainer EcsFargateContainer                 `json:"ingressContainer" yaml:"ingressContainer"`
	Config           EcsFargateConfig                    `json:"config" yaml:"config"`
	Domain           string                              `json:"domain" yaml:"domain"`
	DomainProxied    *bool                               `json:"domainProxied" yaml:"domainProxied"`
	RefResourceNames []string                            `json:"refResourceNames" yaml:"refResourceNames"`
	Secrets          map[string]string                   `json:"secrets" yaml:"secrets"`
	BaseDnsZone      string                              `json:"baseDnsZone" yaml:"baseDnsZone"`
	Dependencies     []api.StackConfigDependencyResource `json:"dependencies" yaml:"dependencies"`
	Volumes          []EcsFargateVolume                  `json:"volumes" yaml:"volumes"`
	Alerts           *api.AlertsConfig                   `json:"alerts" yaml:"alerts"`
	ComposeDir       string                              `json:"composeDir" yaml:"composeDir"`
	CloudExtras      *CloudExtras                        `json:"cloudExtras" yaml:"cloudExtras"`
	StackConfig      *api.StackConfigCompose             `json:"stackConfig" yaml:"stackConfig"`
}

func (i *EcsFargateInput) Uses() []string {
	return i.RefResourceNames
}

func (i *EcsFargateInput) OverriddenBaseZone() string {
	return i.BaseDnsZone
}

func (i *EcsFargateInput) DependsOnResources() []api.StackConfigDependencyResource {
	return i.Dependencies
}

func ToEcsFargateConfig(tpl any, composeCfg compose.Config, stackCfg *api.StackConfigCompose) (any, error) {
	templateCfg, ok := tpl.(*TemplateConfig)
	if !ok {
		return nil, errors.Errorf("template config is not of type aws.TemplateConfig")
	}

	if templateCfg == nil {
		return nil, errors.Errorf("template config is nil")
	}

	accountConfig := &AccountConfig{}
	err := api.ConvertAuth(&templateCfg.AccountConfig, accountConfig)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to convert aws account config")
	}
	// Fold the template-level credentials into AccountConfig since
	// EcsFargateConfig no longer embeds `api.Credentials` directly
	// (its yaml:"credentials" tag collided with the one AccountConfig
	// embeds — see type comment).
	accountConfig.Credentials = templateCfg.Credentials
	res := &EcsFargateInput{
		BaseDnsZone:      stackCfg.BaseDnsZone,
		TemplateConfig:   *templateCfg,
		RefResourceNames: stackCfg.Uses,
		Dependencies:     stackCfg.Dependencies,
		Config: EcsFargateConfig{
			AccountConfig: *accountConfig,
			Version:       stackCfg.Version,
		},
		Alerts:     stackCfg.Alerts,
		Secrets:    stackCfg.Secrets,
		ComposeDir: composeCfg.Project.WorkingDir,
		Volumes: lo.Map(lo.Entries(composeCfg.Project.Volumes), func(v lo.Entry[string, types.VolumeConfig], _ int) EcsFargateVolume {
			return EcsFargateVolume{
				Name: lo.If(v.Value.Name != "", v.Value.Name).Else(v.Key),
			}
		}),
	}

	if stackCfg.Size != nil {
		if res.Config.Cpu, err = strconv.Atoi(stackCfg.Size.Cpu); err != nil {
			return nil, errors.Wrapf(err, "failed to convert cpu size %q to ECS fargate cpu size: must be a number (e.g. 256)", stackCfg.Size.Cpu)
		}
		if res.Config.Memory, err = strconv.Atoi(stackCfg.Size.Memory); err != nil {
			return nil, errors.Wrapf(err, "failed to convert memory size %q to ECS fargate memory size: must be a number (e.g. 512)", stackCfg.Size.Memory)
		}
		if stackCfg.Size.Ephemeral != "" {
			if ephemeral, err := strconv.Atoi(stackCfg.Size.Ephemeral); err != nil {
				return nil, errors.Wrapf(err, "failed to convert ephemeral storage size %q to ECS fargate ephemeral size: must be a number (e.g. 22548578304 (min 21GB))", stackCfg.Size.Ephemeral)
			} else if bytesInGB := bytesToGB(ephemeral); bytesInGB < 21 {
				return nil, errors.Wrapf(err, "ephemeral storage size %q in ECS fargate : must be above 21GB", stackCfg.Size.Ephemeral)
			} else {
				res.Config.EphemeralStorageGB = bytesInGB
			}
		}
	}
	if stackCfg.Scale != nil {
		res.Scale = EcsFargateScale{
			Min: lo.If(stackCfg.Scale.Min == 0, 1).Else(stackCfg.Scale.Min),
			Max: lo.If(stackCfg.Scale.Max == 0, 1).Else(stackCfg.Scale.Max),
		}
		if stackCfg.Scale.Policy != nil {
			if stackCfg.Scale.Policy.Cpu != nil {
				res.Scale.Policies = append(res.Scale.Policies, EcsFargateScalePolicy{
					Type:             ScaleCpu,
					TargetValue:      lo.If(stackCfg.Scale.Policy.Cpu.Max != 0, stackCfg.Scale.Policy.Cpu.Max).Else(70), // Target CPU utilization of 70%
					ScaleInCooldown:  60,                                                                                // Wait 60s between scale-in activities
					ScaleOutCooldown: 60,                                                                                // Wait 60s between scale-out activities
				})
			}
			if stackCfg.Scale.Policy.Memory != nil {
				res.Scale.Policies = append(res.Scale.Policies, EcsFargateScalePolicy{
					Type:             ScaleMemory,
					TargetValue:      lo.If(stackCfg.Scale.Policy.Memory.Max != 0, stackCfg.Scale.Policy.Memory.Max).Else(70), // Target Memory utilization of 70%
					ScaleInCooldown:  60,                                                                                      // Wait 60s between scale-in activities
					ScaleOutCooldown: 60,                                                                                      // Wait 60s between scale-out activities
				})
			}
		}
	} else {
		res.Scale = EcsFargateScale{
			Min: 1,
			Max: 2,
		}
	}

	res.StackConfig = stackCfg

	if stackCfg.CloudExtras != nil {
		awsCloudExtras := &CloudExtras{}
		var err error
		awsCloudExtras, err = api.ConvertDescriptor(stackCfg.CloudExtras, awsCloudExtras)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to convert cloudExtras field to AWS Cloud extras format")
		}
		res.CloudExtras = awsCloudExtras
	}
	res.Scale.Update = FargateRollingUpdate{
		MinHealthyPercent: DefaultMinHealthyPercent,
		MaxPercent:        DefaultMaxPercent,
	}
	// Reject an invalid cloudExtras.rollingUpdate at conversion time; the
	// provisioner resolves (and re-checks) it, so it also works when an older
	// core runs this converter and the block arrives via stackConfig.
	if _, _, err := res.DeploymentPercents(); err != nil {
		return nil, err
	}

	if composeCfg.Project == nil {
		return nil, errors.Errorf("compose config is nil")
	}

	services := lo.Associate(composeCfg.Project.Services, func(svc types.ServiceConfig) (string, types.ServiceConfig) {
		return svc.Name, svc
	})

	for _, svcName := range stackCfg.Runs {
		svc := services[svcName]
		port, err := toRunPort(svc.Ports, svc.Expose)
		if err != nil {
			return EcsFargateInput{}, errors.Wrapf(err, "service %s", svcName)
		}

		liveProbe, err := toLivenessProbe(svc, port)
		if err != nil {
			return EcsFargateInput{}, errors.Wrapf(err, "service %s", svcName)
		}
		startProbe, err := toStartupProbe(svc, port)
		if err != nil {
			return EcsFargateInput{}, errors.Wrapf(err, "service %s", svcName)
		}
		secrets, err := toRunSecrets(svc.Environment)
		if err != nil {
			return EcsFargateInput{}, errors.Wrapf(err, "service %s", svcName)
		}
		context := ""
		dockerFile := ""
		buildArgs := make(map[string]string)
		if svc.Build != nil {
			context = svc.Build.Context
			dockerFile = svc.Build.Dockerfile
			// Apply docker-compose defaults: when context is set but dockerfile is empty, default to "Dockerfile"
			if context != "" && dockerFile == "" {
				dockerFile = "Dockerfile"
			}
			buildArgs = lo.MapValues(svc.Build.Args, func(value *string, _ string) string {
				return lo.FromPtr(value)
			})
		}

		if svc.Image == "" && context == "" && dockerFile == "" {
			return EcsFargateInput{}, errors.Errorf("either `image` or `build` must be specified in docker compose file for service %s", svcName)
		}
		var imageName string
		if svc.Image != "" {
			imageName = svc.Image
		}

		var cpu int
		var memory int

		if cpu, err = toCpu(stackCfg, svc); err != nil {
			return EcsFargateInput{}, err
		}
		if memory, err = toMemory(stackCfg, svc); err != nil {
			return EcsFargateInput{}, err
		}

		res.Containers = append(res.Containers, EcsFargateContainer{
			Name: svcName,
			Image: api.ContainerImage{
				Name:       imageName,
				Context:    context,
				Platform:   api.ImagePlatformLinuxAmd64,
				Dockerfile: dockerFile,
				Build: &api.ContainerImageBuild{
					Args: buildArgs,
				},
			},
			Env:           lo.Assign(toRunEnv(svc.Environment), stackCfg.Env),
			Secrets:       secrets,
			Port:          port,
			LivenessProbe: liveProbe,
			StartupProbe:  startProbe,
			MountPoints:   toMountPoints(svc),
			Cpu:           cpu,
			Memory:        memory,
			DependsOn:     toDependsOn(svc.DependsOn),
			// TODO: cpu, memory
		})
	}

	// keep only mounted volumes
	res.Volumes = lo.Filter(res.Volumes, func(v EcsFargateVolume, _ int) bool {
		return lo.ContainsBy(res.Containers, func(c EcsFargateContainer) bool {
			return lo.ContainsBy(c.MountPoints, func(m EcsFargateMountPoint) bool {
				return m.SourceVolume == v.Name
			})
		})
	})
	iContainers := lo.Filter(composeCfg.Project.Services, func(s types.ServiceConfig, _ int) bool {
		v, hasLabel := s.Labels[api.ComposeLabelIngressContainer]
		return hasLabel && v == "true"
	})
	if len(iContainers) > 1 || len(iContainers) == 0 {
		return nil, errors.Errorf("must have exactly 1 ingress container, but found (%v) in compose files %q,"+
			"did you forget to add label %q to the main container?",
			lo.Map(iContainers, func(item types.ServiceConfig, _ int) string {
				return item.Name
			}), composeCfg.Project.ComposeFiles, api.ComposeLabelIngressContainer)
	}
	res.IngressContainer, _ = lo.Find(res.Containers, func(item EcsFargateContainer) bool {
		return item.Name == iContainers[0].Name
	})
	res.Domain = stackCfg.Domain
	res.DomainProxied = stackCfg.DomainProxied
	if err := res.ValidateContainerSecrets(nil); err != nil {
		return nil, err
	}

	return res, nil
}

type EcsFargateDependsOn struct {
	Container string `json:"container" yaml:"container"`
	Condition string `json:"condition" yaml:"condition"`
}

func toDependsOn(on types.DependsOnConfig) []EcsFargateDependsOn {
	return lo.MapToSlice(on, func(key string, value types.ServiceDependency) EcsFargateDependsOn {
		return EcsFargateDependsOn{
			Container: key,
			Condition: lo.If(value.Condition == "service_healthy", "HEALTHY").Else(
				lo.If(value.Condition == "service_started", "START").Else("HEALTHY"),
			),
		}
	})
}

func bytesToGB(size int) int {
	return size / 1024 / 1024 / 1024
}

func toCpu(cfg *api.StackConfigCompose, svc types.ServiceConfig) (int, error) {
	if len(cfg.Runs) == 1 && cfg.Size != nil {
		if v, err := strconv.Atoi(cfg.Size.Cpu); err != nil {
			return 0, errors.Wrapf(err, "failed to parse cpu value specified for stack: %q", cfg.Size.Cpu)
		} else {
			return v, nil
		}
	}

	if svc.Deploy != nil && svc.Deploy.Resources.Limits != nil {
		if f, err := strconv.ParseFloat(svc.Deploy.Resources.Limits.NanoCPUs, 32); err != nil {
			return 0, errors.Wrapf(err, "failed to parse cpu limit: %q for service %q", svc.Deploy.Resources.Limits.NanoCPUs, svc.Name)
		} else {
			return int(1024.0 * f), nil
		}
	}
	return 256, nil
}

func toMemory(cfg *api.StackConfigCompose, svc types.ServiceConfig) (int, error) {
	if len(cfg.Runs) == 1 && cfg.Size != nil {
		if v, err := strconv.Atoi(cfg.Size.Memory); err != nil {
			return 0, errors.Wrapf(err, "failed to parse memory value specified for stack: %q", cfg.Size.Memory)
		} else {
			return v, nil
		}
	}

	if svc.Deploy != nil && svc.Deploy.Resources.Limits != nil {
		return int(svc.Deploy.Resources.Limits.MemoryBytes) / 1024 / 1024, nil
	}
	return 512, nil
}

func toMountPoints(svc types.ServiceConfig) []EcsFargateMountPoint {
	return lo.Map(svc.Volumes, func(v types.ServiceVolumeConfig, _ int) EcsFargateMountPoint {
		return EcsFargateMountPoint{
			ContainerPath: v.Target,
			ReadOnly:      v.ReadOnly,
			SourceVolume:  v.Source,
		}
	})
}

func toRunPort(ports []types.ServicePortConfig, expose types.StringOrNumberList) (int, error) {
	if len(ports) == 1 {
		return int(ports[0].Target), nil
	}
	if len(expose) == 1 {
		if port, err := strconv.Atoi(expose[0]); err != nil {
			return 0, err
		} else {
			return port, nil
		}
	}
	return 0, errors.Errorf("expected 1 port, got %d ports and %d exposed", len(ports), len(expose))
}

func toStartupProbe(svc types.ServiceConfig, port int) (EcsFargateProbe, error) {
	res := EcsFargateProbe{}
	res.FromHealthCheck(svc, port)
	return res, nil
}

func toLivenessProbe(svc types.ServiceConfig, port int) (EcsFargateProbe, error) {
	res := EcsFargateProbe{}
	res.FromHealthCheck(svc, port)
	return res, nil
}

func (p *EcsFargateProbe) FromHealthCheck(svc types.ServiceConfig, port int) {
	check := svc.HealthCheck
	if check != nil {
		if check.Interval != nil {
			p.IntervalSeconds = int(time.Duration(lo.FromPtr(check.Interval)).Seconds())
		}
		if check.Retries != nil {
			p.Retries = int(lo.FromPtr(check.Retries))
		}
		if check.StartPeriod != nil {
			p.InitialDelaySeconds = int(time.Duration(lo.FromPtr(check.StartPeriod)).Seconds())
		}
		if check.Timeout != nil {
			p.TimeoutSeconds = int(time.Duration(lo.FromPtr(check.Timeout)).Seconds())
		}
		if len(check.Test) > 0 {
			p.Command = check.Test
		}
		if len(check.Test) == 0 {
			p.HttpGet = ProbeHttpGet{
				Path: "/",
				Port: port,
			}
		}
		if ht, ok := svc.Labels[api.ComposeLabelHealthcheckHealthyThreshold]; ok {
			if htInt, err := strconv.Atoi(ht); err != nil {
				fmt.Printf("Healthcheck healthy threshold label error: %d: %v\n", htInt, err)
			} else {
				p.HttpGet.HealthyThreshold = htInt
			}
		}
		if sc, ok := svc.Labels[api.ComposeLabelHealthcheckSuccessCodes]; ok {
			p.HttpGet.SuccessCodes = sc
		}
		if path, ok := svc.Labels[api.ComposeLabelHealthcheckPath]; ok {
			p.HttpGet.Path = path
		}
		if hcPortString, ok := svc.Labels[api.ComposeLabelHealthcheckPort]; ok {
			if hcPort, err := strconv.Atoi(hcPortString); err != nil {
				fmt.Printf("Healthcheck port from label error: %d: %v\n", hcPort, err)
			} else {
				p.HttpGet.Port = hcPort
			}
		}

	}
}

func toRunSecrets(environment types.MappingWithEquals) (map[string]string, error) {
	// TODO: implement secrets with ${secret:blah}
	return map[string]string{}, nil
}

func toRunEnv(environment types.MappingWithEquals) map[string]string {
	res := make(map[string]string)
	for env, envVal := range environment {
		if envVal != nil {
			res[env] = *envVal
		}
	}
	return res
}

func (r *EcsFargateConfig) CredentialsValue() string {
	return api.AuthToString(r)
}

func (r *EcsFargateConfig) ProjectIdValue() string {
	return r.Account
}

// Default ECS rolling-update percentages, applied when neither the converted
// Scale.Update nor cloudExtras.rollingUpdate sets a value.
const (
	DefaultMinHealthyPercent = 100
	DefaultMaxPercent        = 200
)

// DefaultDeploymentRollback leaves the ECS deployment circuit breaker OFF
// unless the stack opts in with `cloudExtras.rollingUpdate.rollback: true`.
//
// Why the breaker helps: with it off, a deployment whose new tasks crash-loop
// keeps replacing tasks until the ECS deployment timeout, leaving the service
// degraded with no automatic return to the last known-good task definition.
// The operator finds out from the alert, not from the deploy.
//
// Why it is nevertheless off by default: the breaker changes what a FAILED
// deploy looks like, and with this provider version it changes it for the
// worse. `plugin/go.mod` pins pulumi-aws v6.83.4, whose `upstream` submodule
// is terraform-provider-aws at f7a3b98d (the 5.100.0 development line). There,
// an ECS service wait — which this plugin asks for by setting
// `ContinueBeforeSteadyState: false` — resolves to `waitServiceStable`, and
// `statusServiceWaitForStable` calls a service stable on exactly three
// conditions: status ACTIVE, one deployment, and desiredCount ==
// runningCount. It never compares the service's running task definition with
// the one that was just deployed, and it never reads the deployment's
// rolloutState. A breaker rollback ends in precisely that shape — one
// deployment, converged, running the PREVIOUS task definition — so the apply
// succeeds and CI reports the deploy green while the old revision serves
// traffic. For a secret rotation that is the worst possible outcome: the
// pipeline says the new value is live and it is not.
//
// Turning the breaker on by default would therefore trade a loud degraded
// service for a silent stale one. Until the plugin itself compares the
// service's running task definition against the one it deployed and fails on a
// mismatch, the breaker stays opt-in, so that the stacks which take it are the
// ones whose operators know a green deploy there needs a second look.
const DefaultDeploymentRollback = false

// EcsRollingUpdate is the opt-in `cloudExtras.rollingUpdate` block. Pointer
// fields keep "unset" distinct from an explicit 0, so `minHealthyPercent: 0`
// is honoured while an omitted field keeps its default.
//
// `minHealthyPercent: 0` + `maxPercent: 100` makes ECS stop the old task
// before starting the new one: needed by a single-task service that holds an
// exclusive lock on shared storage (e.g. a database datadir on EFS).
type EcsRollingUpdate struct {
	MinHealthyPercent *int `json:"minHealthyPercent,omitempty" yaml:"minHealthyPercent,omitempty"`
	MaxPercent        *int `json:"maxPercent,omitempty" yaml:"maxPercent,omitempty"`

	// Rollback controls the ECS deployment circuit breaker. nil means the
	// DefaultDeploymentRollback default (off), which is the behaviour before
	// this option existed: a failed deployment stays half-rolled-out until
	// someone notices.
	//
	// `rollback: true` asks ECS to return the service to its last known-good
	// task definition when a deployment fails. Read DefaultDeploymentRollback
	// before setting it: with the pinned provider version, the rollback itself
	// is not reported — the deploy finishes GREEN with the previous revision
	// running, so a stack that opts in must verify what is live rather than
	// trust the pipeline's exit code.
	//
	// Leave it off for a service whose new tasks are EXPECTED to exit during a
	// deploy (a one-shot migration task, say), where the breaker would read a
	// normal exit as a failed deployment.
	Rollback *bool `json:"rollback,omitempty" yaml:"rollback,omitempty"`
}

// DeploymentRollback reports whether the ECS deployment circuit breaker should
// be created for this service. Only an explicit
// `cloudExtras.rollingUpdate.rollback: true` enables it; everything else —
// no cloudExtras, no rollingUpdate block, or the field omitted — gets the
// DefaultDeploymentRollback default.
func (i *EcsFargateInput) DeploymentRollback() bool {
	if i.CloudExtras == nil || i.CloudExtras.RollingUpdate == nil || i.CloudExtras.RollingUpdate.Rollback == nil {
		return DefaultDeploymentRollback
	}
	return *i.CloudExtras.RollingUpdate.Rollback
}

// DeploymentPercents resolves the ECS service minimumHealthyPercent and
// maximumPercent. Without cloudExtras.rollingUpdate the result is exactly the
// pre-existing behaviour (Scale.Update, 0 meaning the 100/200 default) and no
// validation is applied. With it, the set fields override and the resolved
// pair is validated.
func (i *EcsFargateInput) DeploymentPercents() (minHealthyPercent, maxPercent int, err error) {
	minHealthyPercent = lo.If(i.Scale.Update.MinHealthyPercent == 0, DefaultMinHealthyPercent).Else(i.Scale.Update.MinHealthyPercent)
	maxPercent = lo.If(i.Scale.Update.MaxPercent == 0, DefaultMaxPercent).Else(i.Scale.Update.MaxPercent)

	if i.CloudExtras == nil || i.CloudExtras.RollingUpdate == nil {
		return minHealthyPercent, maxPercent, nil
	}
	ru := i.CloudExtras.RollingUpdate
	if ru.MinHealthyPercent != nil {
		minHealthyPercent = *ru.MinHealthyPercent
	}
	if ru.MaxPercent != nil {
		maxPercent = *ru.MaxPercent
	}
	if err := validateRollingUpdate(minHealthyPercent, maxPercent); err != nil {
		return 0, 0, err
	}
	return minHealthyPercent, maxPercent, nil
}

func validateRollingUpdate(minHealthyPercent, maxPercent int) error {
	switch {
	case minHealthyPercent < 0 || minHealthyPercent > 100:
		return errors.Errorf("cloudExtras.rollingUpdate.minHealthyPercent must be between 0 and 100, got %d", minHealthyPercent)
	case maxPercent < 100 || maxPercent > 200:
		return errors.Errorf("cloudExtras.rollingUpdate.maxPercent must be between 100 and 200, got %d", maxPercent)
	case maxPercent <= minHealthyPercent:
		// e.g. 100/100: ECS can neither stop an old task nor start a new one,
		// so the deployment never makes progress.
		return errors.Errorf("cloudExtras.rollingUpdate: maxPercent (%d) must be greater than minHealthyPercent (%d), otherwise the rolling update cannot make progress", maxPercent, minHealthyPercent)
	}
	return nil
}
