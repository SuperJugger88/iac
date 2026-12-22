// Package gitlab wires the self-hosted GitLab CE (provision role `gitlab`) into the platform as the internal
// CI: the top-level group, its Kubernetes runner (token in OpenBao `ci/gitlab-runner` for the gitops runner
// release), the group CI/CD variables every pipeline reads (Dagger engine, package proxies, image signing),
// the OpenBao JWT role that protected pipelines sign images with, the projects the gitops `git-mirror`
// CronJob keeps in sync with GitHub, and the Pulumi pipelines of `iac` (preview, drift).
package gitlab

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pulumi/pulumi-gitlab/sdk/v10/go/gitlab"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/jwt"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/superjugger88/iac/internal/mirrors"
	"github.com/superjugger88/iac/internal/openbao"
)

type Args struct {
	// e.g. https://gitlab.homelab.internal; the host running Pulumi must trust the internal CA serving it.
	URL string
	// Admin personal access token (scope `api`).
	Token pulumi.StringInput
	Group string
	// DAGGER_ENGINE of every job: the in-cluster engine the runner's job pods reach.
	DaggerEngine       string
	ArtifactKeeperHost string
	// OpenBao as seen from job pods, where Cosign signs through transit.
	OpenBaoInternalAddress string
	OpenBao                *openbao.OpenBao
	// GitHub repositories of the owner, mirrored into one project each by the gitops `git-mirror` CronJob.
	Mirrors []string
	// Fine-grained GitHub token (commit statuses: write) pipelines report their result to the mirrored commit
	// with; nil skips reporting.
	GitHubStatusToken pulumi.StringInput
	// Slack incoming webhook for failed pipelines of the mirrored projects; nil skips it.
	SlackWebhook pulumi.StringInput
	// Pulumi pipelines of the mirrored `iac` project; nil skips them.
	Pulumi *PulumiCI
}

// PulumiCI lets the `iac` pipelines read both stacks: the state backend and the seal OpenBao that decrypts
// its secrets, which the cluster stack opens to protected `iac` pipelines (JWT role PulumiRole).
type PulumiCI struct {
	BackendURL      string
	AccessKeyID     pulumi.StringInput
	SecretAccessKey pulumi.StringInput
	StateCACert     string
	// The seal OpenBao as job pods reach it, e.g. https://openbao-seal.openbao.svc:8200, and its CA.
	SealAddress string
	SealCACert  string
}

// PulumiRole is the JWT role on the seal OpenBao that `iac` pipelines decrypt stack secrets with.
const PulumiRole = "pulumi-ci"

type GitLab struct {
	pulumi.ResourceState
}

// The OpenBao JWT role CI logs in to with the job's `openbao` ID token to sign images.
const signingRole = "ci-cosign"

func New(ctx *pulumi.Context, name string, args Args, opts ...pulumi.ResourceOption) (*GitLab, error) {
	g := &GitLab{}
	if err := ctx.RegisterComponentResource("homelab:index:GitLab", name, g, opts...); err != nil {
		return nil, err
	}
	parent := pulumi.Parent(g)
	provider, err := gitlab.NewProvider(ctx, "gitlab", &gitlab.ProviderArgs{
		BaseUrl: pulumi.String(args.URL + "/api/v4/"),
		Token:   args.Token,
	}, parent)
	if err != nil {
		return nil, err
	}
	in := []pulumi.ResourceOption{parent, pulumi.Provider(provider)}

	group, err := gitlab.NewGroup(ctx, args.Group, &gitlab.GroupArgs{
		Name:            pulumi.String(args.Group),
		Path:            pulumi.String(args.Group),
		VisibilityLevel: pulumi.String("internal"),
	}, append(in, pulumi.Protect(true))...) // deleting it deletes every project
	if err != nil {
		return nil, err
	}

	// One group runner: the gitops `gitlab-runner` release, a pod per job (Kubernetes executor).
	runner, err := gitlab.NewUserRunner(ctx, "kubernetes", &gitlab.UserRunnerArgs{
		RunnerType: pulumi.String("group_type"),
		GroupId: group.ID().ApplyT(func(id pulumi.ID) (int, error) {
			return strconv.Atoi(string(id))
		}).(pulumi.IntOutput),
		Description: pulumi.String("homelab Kubernetes executor (gitops gitlab-runner)"),
		Untagged:    pulumi.Bool(true),
	}, in...)
	if err != nil {
		return nil, err
	}
	if err := args.OpenBao.WriteKV(ctx, "gitlab-runner-token", "ci/gitlab-runner", pulumi.StringMap{
		"runner-token": runner.Token,
		// The chart's Secret format; empty with runner authentication tokens.
		"runner-registration-token": pulumi.String(""),
	}, parent); err != nil {
		return nil, err
	}

	// Settings variables outrank the job variables of the ci-flow component.
	ak := args.ArtifactKeeperHost
	ghcr := fmt.Sprintf("%s/%s/aquasecurity", ak, mirrors.RegistryRemotes["ghcr.io"])
	for _, v := range []struct{ key, value string }{
		{"DAGGER_ENGINE", args.DaggerEngine},
		// No `direct` fallback: every module passes the proxy's scan gate, and CI stays air-gapped.
		{"GOPROXY", fmt.Sprintf("https://%s/go/go-remote", ak)},
		{"NPM_CONFIG_REGISTRY", fmt.Sprintf("https://%s/npm/npm/", ak)},
		{"UV_DEFAULT_INDEX", fmt.Sprintf("https://%s/pypi/pypi/simple", ak)},
		{"ALPINE_MIRROR", fmt.Sprintf("https://%s/alpine/alpine-remote", ak)},
		// Trivy pulls its DBs as OCI artifacts from ghcr.io, proxied by the same remote as images.
		{"TRIVY_DB_REPOSITORY", ghcr + "/trivy-db:2"},
		{"TRIVY_JAVA_DB_REPOSITORY", ghcr + "/trivy-java-db:1"},
		{"TRIVY_CHECKS_BUNDLE_REPOSITORY", ghcr + "/trivy-checks:2"},
		{"COSIGN_SIGNING_KEY", "hashivault://" + openbao.CosignKeyName},
		{"OPENBAO_ADDR", args.OpenBaoInternalAddress},
		{"OPENBAO_JWT_ROLE", signingRole},
		// Pulumi plugins through Artifact Keeper: pulumiverse providers from GitHub releases, the rest from
		// get.pulumi.com. The first matching pattern wins.
		{"PULUMI_PLUGIN_DOWNLOAD_URL_OVERRIDES", pluginOverrides(ak)},
	} {
		if _, err := gitlab.NewGroupVariable(ctx, v.key, &gitlab.GroupVariableArgs{
			Group: group.ID(),
			Key:   pulumi.String(v.key),
			Value: pulumi.String(v.value),
			Raw:   pulumi.Bool(true),
		}, in...); err != nil {
			return nil, err
		}
	}

	if err := signing(ctx, args, parent); err != nil {
		return nil, err
	}
	if args.GitHubStatusToken != nil {
		if _, err := gitlab.NewGroupVariable(ctx, "GITHUB_STATUS_TOKEN", &gitlab.GroupVariableArgs{
			Group:     group.ID(),
			Key:       pulumi.String("GITHUB_STATUS_TOKEN"),
			Value:     args.GitHubStatusToken,
			Masked:    pulumi.Bool(true),
			Protected: pulumi.Bool(true),
			Raw:       pulumi.Bool(true),
		}, in...); err != nil {
			return nil, err
		}
	}
	if err := mirrorProjects(ctx, args, group, parent, in); err != nil {
		return nil, err
	}
	return g, ctx.RegisterResourceOutputs(g, pulumi.Map{})
}

func pluginOverrides(ak string) string {
	download := "https://" + ak + "/api/v1/repositories/%s/download/%s"
	return strings.Join([]string{
		"^talos$=" + fmt.Sprintf(download, "github-remote", "pulumiverse/pulumi-talos/releases/download/v${VERSION}"),
		"^zitadel$=" + fmt.Sprintf(download, "github-remote", "pulumiverse/pulumi-zitadel/releases/download/v${VERSION}"),
		"^policy-opa$=" + fmt.Sprintf(download, "github-remote", "pulumi/pulumi-policy-opa/releases/download/v${VERSION}"),
		"^.*$=" + fmt.Sprintf(download, "pulumi-remote", "releases/plugins"),
	}, ",")
}

// mirrorProjects creates one project per mirrored repository. Every branch and tag is protected and writable
// only by maintainers: only the mirror's group token pushes, so what runs there is exactly what is on GitHub,
// and pipelines of every branch reach protected variables, which `pulumi preview` of a branch needs. The trust
// boundary is therefore write access to the GitHub repositories.
func mirrorProjects(ctx *pulumi.Context, args Args, group *gitlab.Group, parent pulumi.ResourceOption, in []pulumi.ResourceOption) error {
	if len(args.Mirrors) == 0 {
		return nil
	}
	groupID := group.ID().ApplyT(func(id pulumi.ID) (int, error) { return strconv.Atoi(string(id)) }).(pulumi.IntOutput)
	token, err := gitlab.NewGroupAccessToken(ctx, "git-mirror", &gitlab.GroupAccessTokenArgs{
		Group:       group.ID(),
		Name:        pulumi.String("git-mirror"),
		Description: pulumi.String("gitops git-mirror CronJob: pushes GitHub branches and tags"),
		AccessLevel: pulumi.String("maintainer"),
		Scopes:      pulumi.ToStringArray([]string{"write_repository"}),
		RotationConfiguration: gitlab.GroupAccessTokenRotationConfigurationArgs{
			ExpirationDays:   pulumi.Int(90),
			RotateBeforeDays: pulumi.Int(30),
		},
	}, in...)
	if err != nil {
		return err
	}
	if err := args.OpenBao.WriteKV(ctx, "git-mirror-token", "ci/git-mirror", pulumi.StringMap{
		"username": pulumi.String("git-mirror"),
		"token":    token.Token,
	}, parent); err != nil {
		return err
	}

	for _, name := range args.Mirrors {
		project, err := gitlab.NewProject(ctx, name, &gitlab.ProjectArgs{
			Name:                     pulumi.String(name),
			Path:                     pulumi.String(name),
			NamespaceId:              groupID,
			Description:              pulumi.String("Mirror of the GitHub repository " + name + "; changes go through GitHub pull requests"),
			VisibilityLevel:          pulumi.String("internal"),
			DefaultBranch:            pulumi.String("main"),
			MergeRequestsAccessLevel: pulumi.String("disabled"),
			IssuesAccessLevel:        pulumi.String("disabled"),
			ArchiveOnDestroy:         pulumi.Bool(true),
		}, in...)
		if err != nil {
			return err
		}
		for _, p := range []struct {
			key, branch string
			forcePush   bool
		}{
			{"main", "main", false},
			// Feature branches are rebased and force-pushed on GitHub; the mirror follows.
			{"branches", "*", true},
		} {
			if _, err := gitlab.NewBranchProtection(ctx, name+"-"+p.key, &gitlab.BranchProtectionArgs{
				Project:          project.ID(),
				Branch:           pulumi.String(p.branch),
				PushAccessLevel:  pulumi.String("maintainer"),
				MergeAccessLevel: pulumi.String("maintainer"),
				AllowForcePush:   pulumi.Bool(p.forcePush),
			}, in...); err != nil {
				return err
			}
		}
		if _, err := gitlab.NewTagProtection(ctx, name+"-tags", &gitlab.TagProtectionArgs{
			Project:           project.ID(),
			Tag:               pulumi.String("*"),
			CreateAccessLevel: pulumi.String("maintainer"),
		}, in...); err != nil {
			return err
		}
		if args.SlackWebhook != nil {
			if _, err := gitlab.NewIntegrationSlack(ctx, name+"-slack", &gitlab.IntegrationSlackArgs{
				Project:                   project.ID(),
				Webhook:                   args.SlackWebhook,
				PipelineEvents:            pulumi.Bool(true),
				NotifyOnlyBrokenPipelines: pulumi.Bool(true),
				BranchesToBeNotified:      pulumi.String("all"),
				PushEvents:                pulumi.Bool(false),
				TagPushEvents:             pulumi.Bool(false),
				IssuesEvents:              pulumi.Bool(false),
				MergeRequestsEvents:       pulumi.Bool(false),
				NoteEvents:                pulumi.Bool(false),
			}, in...); err != nil {
				return err
			}
		}
		if name == "iac" && args.Pulumi != nil {
			if err := pulumiPipelines(ctx, project, *args.Pulumi, in); err != nil {
				return err
			}
		}
	}
	return nil
}

// pulumiPipelines gives `iac` the state backend, the seal OpenBao and a daily drift run (`.gitlab-ci.yml`).
func pulumiPipelines(ctx *pulumi.Context, project *gitlab.Project, p PulumiCI, in []pulumi.ResourceOption) error {
	for _, v := range []struct {
		key        string
		value      pulumi.StringInput
		file, mask bool
	}{
		{key: "PULUMI_BACKEND_URL", value: pulumi.String(p.BackendURL)},
		{key: "AWS_ACCESS_KEY_ID", value: p.AccessKeyID, mask: true},
		{key: "AWS_SECRET_ACCESS_KEY", value: p.SecretAccessKey, mask: true},
		{key: "AWS_CA_BUNDLE", value: pulumi.String(p.StateCACert), file: true},
		{key: "VAULT_ADDR", value: pulumi.String(p.SealAddress)},
		{key: "VAULT_CACERT", value: pulumi.String(p.SealCACert), file: true},
		{key: "PULUMI_JWT_ROLE", value: pulumi.String(PulumiRole)},
	} {
		variableType := "env_var"
		if v.file {
			variableType = "file"
		}
		if _, err := gitlab.NewProjectVariable(ctx, "iac-"+strings.ToLower(v.key), &gitlab.ProjectVariableArgs{
			Project:      project.ID(),
			Key:          pulumi.String(v.key),
			Value:        v.value,
			VariableType: pulumi.String(variableType),
			Masked:       pulumi.Bool(v.mask),
			Protected:    pulumi.Bool(true),
			Raw:          pulumi.Bool(true),
		}, in...); err != nil {
			return err
		}
	}
	_, err := gitlab.NewPipelineSchedule(ctx, "iac-drift", &gitlab.PipelineScheduleArgs{
		Project:      project.ID(),
		Description:  pulumi.String("Drift: pulumi refresh --preview-only --expect-no-changes on both stacks"),
		Ref:          pulumi.String("refs/heads/main"),
		Cron:         pulumi.String("0 5 * * *"),
		CronTimezone: pulumi.String("UTC"),
	}, in...)
	return err
}

// signing lets protected branches and tags of the group's projects sign with the transit key, and nothing
// else: merge requests and unprotected branches never reach it. OpenBao fetches GitLab's keys over TLS
// with the internal CA.
func signing(ctx *pulumi.Context, args Args, parent pulumi.ResourceOption) error {
	bao := []pulumi.ResourceOption{parent, pulumi.Provider(args.OpenBao.Provider)}
	policy, err := vault.NewPolicy(ctx, signingRole, &vault.PolicyArgs{
		Name: pulumi.String(signingRole),
		Policy: pulumi.String(`path "transit/sign/` + openbao.CosignKeyName + `" { capabilities = ["update"] }
path "transit/sign/` + openbao.CosignKeyName + `/*" { capabilities = ["update"] }
path "transit/keys/` + openbao.CosignKeyName + `" { capabilities = ["read"] }`),
	}, bao...)
	if err != nil {
		return err
	}
	backend, err := jwt.NewAuthBackend(ctx, "jwt-gitlab", &jwt.AuthBackendArgs{
		Path:               pulumi.String("jwt"),
		Type:               pulumi.String("jwt"),
		OidcDiscoveryUrl:   pulumi.String(args.URL),
		OidcDiscoveryCaPem: args.OpenBao.RootCACert,
		BoundIssuer:        pulumi.String(args.URL),
	}, bao...)
	if err != nil {
		return err
	}
	_, err = jwt.NewAuthBackendRole(ctx, signingRole+"-jwt-role", &jwt.AuthBackendRoleArgs{
		Backend:        backend.Path,
		RoleName:       pulumi.String(signingRole),
		RoleType:       pulumi.String("jwt"),
		UserClaim:      pulumi.String("project_path"),
		BoundAudiences: pulumi.ToStringArray([]string{"openbao"}),
		BoundClaims: pulumi.StringMap{
			"namespace_path": pulumi.String(args.Group),
			"ref_protected":  pulumi.String("true"),
		},
		TokenPolicies: pulumi.StringArray{policy.Name},
		TokenTtl:      pulumi.Int(900),
		TokenMaxTtl:   pulumi.Int(900),
	}, bao...)
	return err
}
