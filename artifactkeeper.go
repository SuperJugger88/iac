package main

import (
	"encoding/json"

	ak "github.com/pulumi/pulumi-terraform-provider/sdks/go/artifact-keeper/artifact-keeper"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type artifactKeeperInputs struct {
	host string
	// Admin API token (`artifactKeeperToken`); Pulumi's host must trust the internal CA serving `host`.
	token pulumi.StringInput
	// Zitadel issuer and the Artifact Keeper OIDC client from sso.go.
	zitadelDomain    string
	oidcClientID     pulumi.StringInput
	oidcClientSecret pulumi.StringInput
	githubOwner      string
}

type repoSpec struct {
	key, format, upstream string
	// Cargo serves its sparse index from a separate host.
	index string
}

// Pull-through caches. Public: containerd on the Talos nodes and the Dagger engine fetch anonymously, and
// a remote is read-only. Image remotes keep the keys `registryRemotes` mirrors containerd onto.
var remoteRepos = []repoSpec{
	{key: registryRemotes["docker.io"], format: "docker", upstream: "https://registry-1.docker.io"},
	{key: registryRemotes["ghcr.io"], format: "docker", upstream: "https://ghcr.io"},
	{key: registryRemotes["quay.io"], format: "docker", upstream: "https://quay.io"},
	{key: registryRemotes["registry.k8s.io"], format: "docker", upstream: "https://registry.k8s.io"},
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
	{key: "huggingface-remote", format: "huggingface", upstream: "https://huggingface.co"},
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

func configureArtifactKeeper(ctx *pulumi.Context, cfg artifactKeeperInputs) error {
	provider, err := ak.NewProvider(ctx, "artifact-keeper", &ak.ProviderArgs{
		Endpoint: pulumi.String("https://" + cfg.host),
		Token:    cfg.token,
	})
	if err != nil {
		return err
	}
	opts := pulumi.Provider(provider)

	projects := map[string]*ak.Project{}
	for key, desc := range map[string]string{
		"mirrors":  "Read-only pull-through caches of public registries.",
		"platform": "Hosted and virtual repositories of the homelab teams.",
	} {
		p, err := ak.NewProject(ctx, key, &ak.ProjectArgs{Key: pulumi.String(key), Name: pulumi.String(key), Description: pulumi.String(desc)}, opts)
		if err != nil {
			return err
		}
		projects[key] = p
	}

	repos := map[string]*ak.Repository{}
	newRepo := func(key string, args *ak.RepositoryArgs, extra ...pulumi.ResourceOption) error {
		args.Key = pulumi.String(key)
		args.Name = pulumi.String(key)
		r, err := ak.NewRepository(ctx, key, args, append(extra, opts)...)
		repos[key] = r
		return err
	}
	for _, r := range remoteRepos {
		args := &ak.RepositoryArgs{
			Format:      pulumi.String(r.format),
			RepoType:    pulumi.String("remote"),
			UpstreamUrl: pulumi.String(r.upstream),
			Visibility:  pulumi.String("public"),
			ProjectId:   projects["mirrors"].ID(),
		}
		if r.index != "" {
			args.IndexUpstreamUrl = pulumi.String(r.index)
		}
		if err := newRepo(r.key, args); err != nil {
			return err
		}
	}
	for _, r := range localRepos {
		if err := newRepo(r.key, &ak.RepositoryArgs{
			Format:     pulumi.String(r.format),
			RepoType:   pulumi.String("local"),
			Visibility: pulumi.String("internal"),
			ProjectId:  projects["platform"].ID(),
		}, pulumi.Protect(true)); err != nil { // holds published artifacts
			return err
		}
	}
	for key, members := range virtualRepos {
		args := &ak.RepositoryArgs{
			Format:     pulumi.String(key),
			RepoType:   pulumi.String("virtual"),
			Members:    pulumi.ToStringArray(members),
			Visibility: pulumi.String("public"),
			ProjectId:  projects["platform"].ID(),
		}
		if key == "npm" {
			// A public package never shadows a hosted name (dependency confusion).
			args.NpmVirtualIsolateHostedNames = pulumi.Bool(true)
		}
		var deps []pulumi.Resource
		for _, m := range members {
			deps = append(deps, repos[m])
		}
		if err := newRepo(key, args, pulumi.DependsOn(deps)); err != nil {
			return err
		}
	}

	// People sign in through Zitadel; `platform-admins` become administrators, `developers` publish.
	sso, err := ak.NewSsoOidc(ctx, "zitadel", &ak.SsoOidcArgs{
		Name:              pulumi.String("zitadel"),
		IssuerUrl:         pulumi.String("https://" + cfg.zitadelDomain),
		ClientId:          cfg.oidcClientID,
		ClientSecret:      cfg.oidcClientSecret,
		Scopes:            pulumi.ToStringArray([]string{"openid", "profile", "email"}),
		AutoCreateUsers:   pulumi.Bool(true),
		MapGroupsToGroups: pulumi.Bool(true),
		AttributeMapping:  pulumi.StringMap{"groups_claim": pulumi.String("groups"), "admin_group": pulumi.String(roleAdmins)},
	}, opts)
	if err != nil {
		return err
	}
	developers, err := ak.NewSsoOidcGroup(ctx, roleDevelopers, &ak.SsoOidcGroupArgs{ProviderId: sso.ID(), Name: pulumi.String(roleDevelopers)}, opts)
	if err != nil {
		return err
	}

	// CI publishes with GitHub Actions OIDC: no long-lived registry token in CI.
	ciPublishers, err := ak.NewGroup(ctx, "ci-publishers", &ak.GroupArgs{
		Name:        pulumi.String("ci-publishers"),
		Description: pulumi.String("GitHub Actions of the default branch and release tags (CI OIDC)."),
	}, opts)
	if err != nil {
		return err
	}
	var localIDs pulumi.StringArray
	for _, r := range localRepos {
		localIDs = append(localIDs, repos[r.key].ID().ToStringOutput())
		for name, principal := range map[string]pulumi.IDOutput{roleDevelopers: developers.ID(), "ci-publishers": ciPublishers.ID()} {
			if _, err := ak.NewPermission(ctx, name+"-"+r.key, &ak.PermissionArgs{
				PrincipalType: pulumi.String("group"),
				PrincipalId:   principal,
				TargetType:    pulumi.String("repository"),
				TargetId:      repos[r.key].ID(),
				Actions:       pulumi.ToStringArray([]string{"read", "write"}),
			}, opts); err != nil {
				return err
			}
		}
	}

	github, err := ak.NewCiOidcProvider(ctx, "github-actions", &ak.CiOidcProviderArgs{
		Name:         pulumi.String("github-actions"),
		ProviderType: pulumi.String("github"),
		IssuerUrl:    pulumi.String("https://token.actions.githubusercontent.com"),
		Audience:     pulumi.String("artifact-keeper"),
		TokenTtlSecs: pulumi.Float64(900),
	}, opts)
	if err != nil {
		return err
	}
	// Claim filters are exact matches ANDed per key: the default branch, and any tag, of the owner's repositories.
	for name, filter := range map[string]map[string]string{
		"github-main":         {"repository_owner": cfg.githubOwner, "ref": "refs/heads/main"},
		"github-release-tags": {"repository_owner": cfg.githubOwner, "ref_type": "tag"},
	} {
		claims, err := json.Marshal(filter)
		if err != nil {
			return err
		}
		if _, err := ak.NewCiOidcIdentityMapping(ctx, name, &ak.CiOidcIdentityMappingArgs{
			ProviderId:      github.ID(),
			Name:            pulumi.String(name),
			ClaimFilters:    pulumi.String(claims),
			AllowedRepoIds:  localIDs,
			GroupBindingIds: pulumi.StringArray{ciPublishers.ID()},
		}, opts); err != nil {
			return err
		}
	}

	// Personal and service-account tokens always expire.
	_, err = ak.NewTokenPolicy(ctx, "token-policy", &ak.TokenPolicyArgs{
		RequireExpiration:      pulumi.Bool(true),
		MinDays:                pulumi.Float64(1),
		DefaultDays:            pulumi.Float64(30),
		MaxDays:                pulumi.Float64(90),
		ApplyToServiceAccounts: pulumi.Bool(true),
	}, opts)
	return err
}
