// Package artifactkeeper declares Artifact Keeper through its bridged Terraform provider: read-only
// pull-through caches of every public registry, protected hosted repositories with one virtual URL per
// ecosystem, Zitadel SSO groups, GitLab CI OIDC publishing, and expiring tokens. Every proxy cache is
// declared here, never clicked in the UI.
package artifactkeeper

import (
	"encoding/json"
	"slices"
	"strings"

	ak "github.com/pulumi/pulumi-terraform-provider/sdks/go/artifact-keeper/artifact-keeper"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/superjugger88/iac/internal/mirrors"
	"github.com/superjugger88/iac/internal/sso"
)

type Args struct {
	Host string
	// Admin API token; the host running Pulumi must trust the internal CA serving Host.
	Token pulumi.StringInput
	// Zitadel issuer and the Artifact Keeper OIDC client the sso component created.
	ZitadelDomain    string
	OIDCClientID     pulumi.StringInput
	OIDCClientSecret pulumi.StringInput
	// GitLab CI publishing with its ID tokens; nil until GitLab runs.
	CI *CI
}

type CI struct {
	// GitLab URL, the issuer of its CI ID tokens.
	Issuer string
	// Top-level group whose protected branches and tags may publish.
	Group string
}

type ArtifactKeeper struct {
	pulumi.ResourceState

	// Remote repositories; they must exist before Argo CD pulls charts through them.
	Remotes []pulumi.Resource
}

type repoSpec struct {
	key, format, upstream string
	// Cargo serves its sparse index from a separate host.
	index string
}

// Pull-through caches. Public: containerd on the Talos nodes and the Dagger engine fetch anonymously, and
// a remote is read-only. Image remotes keep the keys containerd mirrors onto (mirrors.RegistryRemotes).
var remoteRepos = []repoSpec{
	{key: mirrors.RegistryRemotes["docker.io"], format: "docker", upstream: "https://registry-1.docker.io"},
	{key: mirrors.RegistryRemotes["ghcr.io"], format: "docker", upstream: "https://ghcr.io"},
	{key: mirrors.RegistryRemotes["quay.io"], format: "docker", upstream: "https://quay.io"},
	{key: mirrors.RegistryRemotes["registry.k8s.io"], format: "docker", upstream: "https://registry.k8s.io"},
	{key: mirrors.RegistryRemotes["registry.dagger.io"], format: "docker", upstream: "https://registry.dagger.io"},
	{key: mirrors.RegistryRemotes["gcr.io"], format: "docker", upstream: "https://gcr.io"},
	{key: mirrors.RegistryRemotes["cgr.dev"], format: "docker", upstream: "https://cgr.dev"},
	{key: mirrors.RegistryRemotes["registry.gitlab.com"], format: "docker", upstream: "https://registry.gitlab.com"},
	{key: "go-remote", format: "go", upstream: "https://proxy.golang.org"},
	{key: "npm-remote", format: "npm", upstream: "https://registry.npmjs.org"},
	{key: "pypi-remote", format: "pypi", upstream: "https://pypi.org"},
	{key: "cargo-remote", format: "cargo", upstream: "https://crates.io", index: "https://index.crates.io"},
	{key: "maven-remote", format: "maven", upstream: "https://repo1.maven.org/maven2"},
	{key: "nuget-remote", format: "nuget", upstream: "https://api.nuget.org"},
	{key: "rubygems-remote", format: "rubygems", upstream: "https://rubygems.org"},
	{key: "hex-remote", format: "hex", upstream: "https://repo.hex.pm"},
	{key: "composer-remote", format: "composer", upstream: "https://repo.packagist.org"},
	{key: "cran-remote", format: "cran", upstream: "https://cran.r-project.org"},
	{key: "conda-remote", format: "conda", upstream: "https://conda.anaconda.org/conda-forge"},
	{key: "alpine-remote", format: "alpine", upstream: "https://dl-cdn.alpinelinux.org/alpine"},
	{key: "debian-remote", format: "debian", upstream: "https://deb.debian.org/debian"},
	// GitLab CE Linux packages for the `gitlab` host role in provision.
	{key: "gitlab-ce-remote", format: "debian", upstream: "https://packages.gitlab.com/gitlab/gitlab-ce/debian"},
	{key: "huggingface-remote", format: "huggingface", upstream: "https://huggingface.co"},
	// Release assets (Grafana datasource plugins), pinned raw files (dashboards and alert rules the
	// victoria-metrics sync-job loads) and the GitLab package signing key, served as
	// `/api/v1/repositories/<key>/download/<path>`.
	{key: "github-remote", format: "generic", upstream: "https://github.com"},
	{key: "github-raw-remote", format: "generic", upstream: "https://raw.githubusercontent.com"},
	{key: "gitlab-packages-remote", format: "generic", upstream: "https://packages.gitlab.com"},
	// Pulumi resource plugins for the `iac` pipelines (PULUMI_PLUGIN_DOWNLOAD_URL_OVERRIDES).
	{key: "pulumi-remote", format: "generic", upstream: "https://get.pulumi.com"},
}

// HTTP Helm repositories of `gitops/appsets/platform.yaml`; OCI charts come through the image remotes.
// A chart repository added there needs its upstream here, or Argo CD gets a 404 once the mirror is on.
var helmUpstreams = []string{
	"https://helm.cilium.io",
	"https://charts.jetstack.io",
	"https://openebs.github.io/openebs",
	"https://cloudnative-pg.io/charts",
	"https://openbao.github.io/openbao-helm",
	"https://charts.external-secrets.io",
	"https://kyverno.github.io/kyverno",
	"https://charts.rustfs.com",
	"https://charts.zitadel.com",
	"https://artifact-keeper.github.io/artifact-keeper-iac",
	"https://argoproj.github.io/argo-helm",
	"https://kedacore.github.io/charts",
	"https://victoriametrics.github.io/helm-charts",
	"https://open-telemetry.github.io/opentelemetry-helm-charts",
	"https://helm.vector.dev",
	"https://robusta-charts.storage.googleapis.com",
	"https://kubernetes-sigs.github.io/external-dns",
	"https://charts.crossplane.io/stable",
	"https://vmware-tanzu.github.io/helm-charts",
	"https://prometheus-community.github.io/helm-charts",
	"https://charts.gitlab.io",
}

// helmRemoteKey must match the key the `platform` ApplicationSet template derives from `repoURL`.
func helmRemoteKey(upstream string) string {
	return "helm-" + strings.NewReplacer(".", "-", "/", "-").Replace(strings.TrimPrefix(upstream, "https://"))
}

// Hosted repositories teams and CI publish to; readable by any signed-in principal.
var localRepos = []repoSpec{
	{key: "docker-local", format: "docker"},
	{key: "helm-local", format: "helm"},
	{key: "npm-local", format: "npm"},
	{key: "pypi-local", format: "pypi"},
	{key: "maven-local", format: "maven"},
	{key: "cargo-local", format: "cargo"},
	{key: "generic-local", format: "generic"},
}

// One URL per ecosystem: internal packages first, then the public cache (key = format).
var virtualRepos = map[string][]string{
	"npm":   {"npm-local", "npm-remote"},
	"pypi":  {"pypi-local", "pypi-remote"},
	"maven": {"maven-local", "maven-remote"},
	"cargo": {"cargo-local", "cargo-remote"},
}

func New(ctx *pulumi.Context, name string, args Args, opts ...pulumi.ResourceOption) (*ArtifactKeeper, error) {
	a := &ArtifactKeeper{}
	if err := ctx.RegisterComponentResource("homelab:index:ArtifactKeeper", name, a, opts...); err != nil {
		return nil, err
	}
	provider, err := ak.NewProvider(ctx, "artifact-keeper", &ak.ProviderArgs{
		Endpoint: pulumi.String("https://" + args.Host),
		Token:    args.Token,
	}, pulumi.Parent(a))
	if err != nil {
		return nil, err
	}
	in := []pulumi.ResourceOption{pulumi.Parent(a), pulumi.Provider(provider)}

	projects := map[string]*ak.Project{}
	for key, desc := range map[string]string{
		"mirrors":  "Read-only pull-through caches of public registries.",
		"platform": "Hosted and virtual repositories of the homelab teams.",
	} {
		p, err := ak.NewProject(ctx, key, &ak.ProjectArgs{Key: pulumi.String(key), Name: pulumi.String(key), Description: pulumi.String(desc)}, in...)
		if err != nil {
			return nil, err
		}
		projects[key] = p
	}

	repos := map[string]*ak.Repository{}
	newRepo := func(key string, repoArgs *ak.RepositoryArgs, extra ...pulumi.ResourceOption) error {
		repoArgs.Key = pulumi.String(key)
		repoArgs.Name = pulumi.String(key)
		r, err := ak.NewRepository(ctx, key, repoArgs, append(slices.Clone(in), extra...)...)
		repos[key] = r
		return err
	}
	specs := slices.Clone(remoteRepos)
	for _, u := range helmUpstreams {
		specs = append(specs, repoSpec{key: helmRemoteKey(u), format: "helm", upstream: u})
	}
	for _, r := range specs {
		repoArgs := &ak.RepositoryArgs{
			Format:      pulumi.String(r.format),
			RepoType:    pulumi.String("remote"),
			UpstreamUrl: pulumi.String(r.upstream),
			Visibility:  pulumi.String("public"),
			ProjectId:   projects["mirrors"].ID(),
		}
		if r.index != "" {
			repoArgs.IndexUpstreamUrl = pulumi.String(r.index)
		}
		if err := newRepo(r.key, repoArgs); err != nil {
			return nil, err
		}
		a.Remotes = append(a.Remotes, repos[r.key])
	}
	for _, r := range localRepos {
		if err := newRepo(r.key, &ak.RepositoryArgs{
			Format:     pulumi.String(r.format),
			RepoType:   pulumi.String("local"),
			Visibility: pulumi.String("internal"),
			ProjectId:  projects["platform"].ID(),
		}, pulumi.Protect(true)); err != nil { // holds published artifacts
			return nil, err
		}
	}
	for key, members := range virtualRepos {
		repoArgs := &ak.RepositoryArgs{
			Format:     pulumi.String(key),
			RepoType:   pulumi.String("virtual"),
			Members:    pulumi.ToStringArray(members),
			Visibility: pulumi.String("public"),
			ProjectId:  projects["platform"].ID(),
		}
		if key == "npm" {
			// A public package never shadows a hosted name (dependency confusion).
			repoArgs.NpmVirtualIsolateHostedNames = pulumi.Bool(true)
		}
		var deps []pulumi.Resource
		for _, m := range members {
			deps = append(deps, repos[m])
		}
		if err := newRepo(key, repoArgs, pulumi.DependsOn(deps)); err != nil {
			return nil, err
		}
	}

	// People sign in through Zitadel; `platform-admins` become administrators, `developers` publish.
	zitadel, err := ak.NewSsoOidc(ctx, "zitadel", &ak.SsoOidcArgs{
		Name:              pulumi.String("zitadel"),
		IssuerUrl:         pulumi.String("https://" + args.ZitadelDomain),
		ClientId:          args.OIDCClientID,
		ClientSecret:      args.OIDCClientSecret,
		Scopes:            pulumi.ToStringArray([]string{"openid", "profile", "email"}),
		AutoCreateUsers:   pulumi.Bool(true),
		MapGroupsToGroups: pulumi.Bool(true),
		AttributeMapping:  pulumi.StringMap{"groups_claim": pulumi.String("groups"), "admin_group": pulumi.String(sso.RoleAdmins)},
	}, in...)
	if err != nil {
		return nil, err
	}
	developers, err := ak.NewSsoOidcGroup(ctx, sso.RoleDevelopers, &ak.SsoOidcGroupArgs{ProviderId: zitadel.ID(), Name: pulumi.String(sso.RoleDevelopers)}, in...)
	if err != nil {
		return nil, err
	}
	// CI publishes with its job's OIDC token: no long-lived registry token in CI.
	ciPublishers, err := ak.NewGroup(ctx, "ci-publishers", &ak.GroupArgs{
		Name:        pulumi.String("ci-publishers"),
		Description: pulumi.String("GitLab CI jobs of protected branches and tags (CI OIDC)."),
	}, in...)
	if err != nil {
		return nil, err
	}
	var localIDs pulumi.StringArray
	for _, r := range localRepos {
		localIDs = append(localIDs, repos[r.key].ID().ToStringOutput())
		for principalName, principal := range map[string]pulumi.IDOutput{sso.RoleDevelopers: developers.ID(), "ci-publishers": ciPublishers.ID()} {
			if _, err := ak.NewPermission(ctx, principalName+"-"+r.key, &ak.PermissionArgs{
				PrincipalType: pulumi.String("group"),
				PrincipalId:   principal,
				TargetType:    pulumi.String("repository"),
				TargetId:      repos[r.key].ID(),
				Actions:       pulumi.ToStringArray([]string{"read", "write"}),
			}, in...); err != nil {
				return nil, err
			}
		}
	}

	if args.CI != nil {
		gitlab, err := ak.NewCiOidcProvider(ctx, "gitlab-ci", &ak.CiOidcProviderArgs{
			Name:         pulumi.String("gitlab-ci"),
			ProviderType: pulumi.String("gitlab"),
			IssuerUrl:    pulumi.String(args.CI.Issuer),
			Audience:     pulumi.String("artifact-keeper"),
			TokenTtlSecs: pulumi.Float64(900),
		}, in...)
		if err != nil {
			return nil, err
		}
		// Claim filters are exact matches ANDed per key: protected branches and tags of the group's projects.
		claims, err := json.Marshal(map[string]string{"namespace_path": args.CI.Group, "ref_protected": "true"})
		if err != nil {
			return nil, err
		}
		if _, err := ak.NewCiOidcIdentityMapping(ctx, "gitlab-protected", &ak.CiOidcIdentityMappingArgs{
			ProviderId:      gitlab.ID(),
			Name:            pulumi.String("gitlab-protected"),
			ClaimFilters:    pulumi.String(claims),
			AllowedRepoIds:  localIDs,
			GroupBindingIds: pulumi.StringArray{ciPublishers.ID()},
		}, in...); err != nil {
			return nil, err
		}
	}

	// Personal and service-account tokens always expire.
	if _, err := ak.NewTokenPolicy(ctx, "token-policy", &ak.TokenPolicyArgs{
		RequireExpiration:      pulumi.Bool(true),
		MinDays:                pulumi.Float64(1),
		DefaultDays:            pulumi.Float64(30),
		MaxDays:                pulumi.Float64(90),
		ApplyToServiceAccounts: pulumi.Bool(true),
	}, in...); err != nil {
		return nil, err
	}
	return a, ctx.RegisterResourceOutputs(a, pulumi.Map{})
}
