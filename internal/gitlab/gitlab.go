// Package gitlab wires the self-hosted GitLab CE (provision role `gitlab`) into the platform as the internal
// CI: the top-level group, its Kubernetes runner (token in OpenBao `ci/gitlab-runner` for the gitops runner
// release), the group CI/CD variables every pipeline reads (Dagger engine, package proxies, image signing),
// and the OpenBao JWT role that protected pipelines sign images with.
package gitlab

import (
	"fmt"
	"strconv"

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
}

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
	return g, ctx.RegisterResourceOutputs(g, pulumi.Map{})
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
