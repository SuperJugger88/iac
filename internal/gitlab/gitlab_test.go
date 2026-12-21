package gitlab

import (
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/superjugger88/iac/internal/mocks"
	"github.com/superjugger88/iac/internal/openbao"
	"github.com/superjugger88/iac/internal/sso"
	"github.com/superjugger88/iac/internal/storage"
)

// The platform components together, as the platform stack composes them.
func TestPlatform(t *testing.T) {
	if _, err := mocks.Run(t, func(ctx *pulumi.Context) error {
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
		})
		return err
	}); err != nil {
		t.Fatalf("synthesis failed: %v", err)
	}
}
