package artifactkeeper

import (
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/superjugger88/iac/internal/mirrors"
	"github.com/superjugger88/iac/internal/mocks"
)

func TestNew(t *testing.T) {
	if _, err := mocks.Run(t, func(ctx *pulumi.Context) error {
		_, err := New(ctx, "artifact-keeper", Args{
			Host:             "artifacts.homelab.internal",
			Token:            pulumi.String("ak-token"),
			ZitadelDomain:    "auth.homelab.internal",
			OIDCClientID:     pulumi.String("cid"),
			OIDCClientSecret: pulumi.String("csec"),
			CI:               &CI{Issuer: "https://gitlab.homelab.internal", Group: "homelab"},
		})
		return err
	}); err != nil {
		t.Fatalf("synthesis failed: %v", err)
	}
}

// A Talos mirror or a virtual member naming a repository Artifact Keeper lacks answers 404 on every pull.
func TestRepositoriesResolve(t *testing.T) {
	formats := map[string]string{}
	for _, r := range append(append([]repoSpec{}, remoteRepos...), localRepos...) {
		if _, dup := formats[r.key]; dup {
			t.Errorf("repository %q declared twice", r.key)
		}
		formats[r.key] = r.format
	}
	for _, u := range helmUpstreams {
		key := helmRemoteKey(u)
		if _, dup := formats[key]; dup {
			t.Errorf("Helm remote %q (%s) declared twice", key, u)
		}
		formats[key] = "helm"
	}
	if got := helmRemoteKey("https://charts.crossplane.io/stable"); got != "helm-charts-crossplane-io-stable" {
		t.Errorf("helmRemoteKey = %q", got)
	}
	for registry, key := range mirrors.RegistryRemotes {
		if formats[key] != "docker" {
			t.Errorf("Talos mirror %s -> %q: no docker remote with that key", registry, key)
		}
	}
	for virtual, members := range virtualRepos {
		for _, m := range members {
			if formats[m] != virtual {
				t.Errorf("virtual %q member %q: format %q, want %q", virtual, m, formats[m], virtual)
			}
		}
	}
}
