package gitlab

import (
	"slices"
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/superjugger88/iac/internal/mocks"
	"github.com/superjugger88/iac/internal/openbao"
	"github.com/superjugger88/iac/internal/sso"
	"github.com/superjugger88/iac/internal/storage"
)

// The platform components together, as the platform stack composes them.
func TestPlatform(t *testing.T) {
	created, err := mocks.Run(t, func(ctx *pulumi.Context) error {
		bao, err := openbao.New(ctx, "openbao", openbao.Args{
			Address:          "https://bao.homelab.internal",
			Token:            pulumi.String("s.test"),
			KubernetesHost:   "https://kubernetes.default.svc",
			KubernetesCACert: pulumi.String("ca"),
			InternalDomain:   "homelab.internal",
			SaltMasterCIDRs:  []string{"10.0.0.5/32"},
			SaltHostNames:    []string{"gitlab.homelab.internal"},
		})
		if err != nil {
			return err
		}
		if _, err := sso.New(ctx, "zitadel", sso.Args{
			Domain:         "auth.homelab.internal",
			JWTProfileJSON: pulumi.String(`{"type":"application"}`),
			OrgID:          "1",
			InternalDomain: "homelab.internal",
			OpenBao:        bao,
			SAMLApps:       []sso.SAMLApp{{Name: "example-saml", EntityID: "https://sp.homelab.internal/metadata", AcsURL: "https://sp.homelab.internal/acs"}},
		}); err != nil {
			return err
		}
		if _, err := storage.New(ctx, "rustfs", storage.Args{Endpoint: "s3.homelab.internal:443", OpenBao: bao}); err != nil {
			return err
		}
		_, err = New(ctx, "gitlab", Args{
			URL:                    "https://gitlab.homelab.internal",
			Token:                  pulumi.String("glpat-test"),
			Group:                  "homelab",
			DaggerEngine:           "tcp://dagger-engine.dagger.svc.cluster.local:1234",
			ArtifactKeeperHost:     "artifacts.homelab.internal",
			OpenBaoInternalAddress: "http://openbao.openbao.svc.cluster.local:8200",
			OpenBao:                bao,
			Mirrors:                []string{"gitops", "iac"},
			GitHubStatusToken:      pulumi.String("github_pat_test"),
			SlackWebhook:           pulumi.String("https://hooks.slack.test/x"),
			Pulumi: &PulumiCI{
				BackendURL:      "s3://pulumi-state?endpoint=https://state.homelab.internal:9000",
				AccessKeyID:     pulumi.String("pulumi"),
				SecretAccessKey: pulumi.String("secret"),
				StateCACert:     "state-ca",
				SealAddress:     "https://openbao-seal.openbao.svc:8200",
				SealCACert:      "seal-ca",
			},
		})
		return err
	})
	if err != nil {
		t.Fatalf("synthesis failed: %v", err)
	}
	for _, want := range []string{
		"gitlab:index/groupAccessToken:GroupAccessToken:git-mirror",
		"vault:kv/secretV2:SecretV2:git-mirror-token",
		"gitlab:index/branchProtection:BranchProtection:gitops-branches",
		"gitlab:index/tagProtection:TagProtection:iac-tags",
		"gitlab:index/integrationSlack:IntegrationSlack:gitops-slack",
		"gitlab:index/projectVariable:ProjectVariable:iac-aws_secret_access_key",
		"gitlab:index/pipelineSchedule:PipelineSchedule:iac-drift",
		"gitlab:index/groupVariable:GroupVariable:PULUMI_PLUGIN_DOWNLOAD_URL_OVERRIDES",
	} {
		if !slices.Contains(created, want) {
			t.Errorf("missing %s", want)
		}
	}
	// Only iac runs Pulumi: no other mirror gets the state keys.
	if slices.Contains(created, "gitlab:index/projectVariable:ProjectVariable:gitops-aws_secret_access_key") {
		t.Error("state keys leaked to a non-iac project")
	}
}

// The overrides are matched in order: the GitHub-hosted plugins must come before the catch-all.
func TestPluginOverridesOrder(t *testing.T) {
	got := strings.Split(pluginOverrides("ak.test"), ",")
	if len(got) != 4 || !strings.HasPrefix(got[0], "^talos$=") || !strings.HasPrefix(got[1], "^zitadel$=") || !strings.HasPrefix(got[2], "^policy-opa$=") || !strings.HasPrefix(got[3], "^.*$=https://ak.test/api/v1/repositories/pulumi-remote/download/releases/plugins") {
		t.Fatalf("unexpected overrides: %q", got)
	}
}
