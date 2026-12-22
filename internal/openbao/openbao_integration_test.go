//go:build integration

package openbao

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/auto"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

// TestNewAgainstOpenBao applies the component to a real OpenBao dev server (ci-flow `integrationServices`,
// OPENBAO_ADDR and OPENBAO_TOKEN) with the Pulumi CLI and a throwaway local backend, then reads back what
// other services depend on: the internal PKI role, the signing key and the Salt roles.
func TestNewAgainstOpenBao(t *testing.T) {
	addr, token := os.Getenv("OPENBAO_ADDR"), os.Getenv("OPENBAO_TOKEN")
	if addr == "" || token == "" {
		t.Fatal("OPENBAO_ADDR and OPENBAO_TOKEN must point at an OpenBao dev server")
	}
	// The dev server mounts KV at secret/, which the component creates itself.
	if status := call(t, http.MethodDelete, addr+"/v1/sys/mounts/secret", token); status != http.StatusNoContent && status != http.StatusOK {
		t.Fatalf("unmount secret/: HTTP %d", status)
	}

	ctx := context.Background()
	state := t.TempDir()
	stack, err := auto.UpsertStackInlineSource(ctx, "integration", "homelab-openbao", func(ctx *pulumi.Context) error {
		_, err := New(ctx, "openbao", Args{
			Address:          addr,
			Token:            pulumi.String(token),
			KubernetesHost:   "https://kubernetes.default.svc",
			KubernetesCACert: pulumi.String("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----"),
			InternalDomain:   "homelab.internal",
			SaltMasterCIDRs:  []string{"10.0.0.5/32"},
			SaltHostNames:    []string{"gitlab.homelab.internal"},
		})
		return err
	}, auto.EnvVars(map[string]string{
		"PULUMI_BACKEND_URL":       "file://" + state,
		"PULUMI_CONFIG_PASSPHRASE": "integration",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stack.Up(ctx); err != nil {
		t.Fatalf("pulumi up: %v", err)
	}

	for _, path := range []string{
		"/v1/pki/roles/" + PKIRole,
		"/v1/transit/keys/" + CosignKeyName,
		"/v1/sys/policies/acl/salt-master",
		"/v1/auth/token/roles/salt-minion",
	} {
		if status := call(t, http.MethodGet, addr+path, token); status != http.StatusOK {
			t.Errorf("GET %s: HTTP %d", path, status)
		}
	}
}

func call(t *testing.T, method, url, token string) int {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
