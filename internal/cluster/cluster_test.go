package cluster

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/superjugger88/iac/internal/mocks"
)

func TestNew(t *testing.T) {
	created, err := mocks.Run(t, func(ctx *pulumi.Context) error {
		_, err := New(ctx, "homelab", Args{
			Name:                "homelab",
			Endpoint:            "https://10.0.0.10:6443",
			ControlPlaneIPs:     []string{"10.0.0.10"},
			WorkerIPs:           []string{"10.0.0.11"},
			GitopsRepoURL:       "https://github.com/superjugger88/gitops.git",
			LoadBalancerCIDR:    "10.0.0.240/28",
			ArtifactKeeperHost:  "artifacts.homelab.internal",
			Seal:                SealArgs{Address: "https://192.168.1.5:8200", Token: pulumi.String("s.seal"), CACertFile: "/dev/null", CIIssuer: "https://gitlab.homelab.internal", CIProject: "homelab/iac"},
			RootCACert:          "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
			CosignPublicKey:     "-----BEGIN PUBLIC KEY-----\nv1\n-----END PUBLIC KEY-----",
			ArtifactKeeperReady: true,
		})
		return err
	})
	if err != nil {
		t.Fatalf("synthesis failed: %v", err)
	}
	if len(created) < 15 {
		t.Fatalf("expected >= 15 resources, got %d", len(created))
	}
	if !slices.Contains(created, "vault:jwt/authBackendRole:AuthBackendRole:pulumi-ci") {
		t.Error("seal OpenBao has no pulumi-ci role for the iac pipelines")
	}
}

func TestNewRejectsEmptyControlPlane(t *testing.T) {
	if _, err := mocks.Run(t, func(ctx *pulumi.Context) error {
		_, err := New(ctx, "homelab", Args{Name: "homelab"})
		return err
	}); err == nil {
		t.Fatal("expected error when controlPlaneIps is empty")
	}
}

// containerd only reaches Artifact Keeper's path-based remotes when the endpoint carries `/v2/<remote>`
// and overridePath stops it from appending another `/v2`.
func TestMachinePatchMirrorsThroughArtifactKeeper(t *testing.T) {
	raw, err := machinePatch("artifacts.homelab.internal")
	if err != nil {
		t.Fatal(err)
	}
	var patch struct {
		Machine struct {
			Registries struct {
				Mirrors map[string]struct {
					Endpoints    []string `json:"endpoints"`
					OverridePath bool     `json:"overridePath"`
				} `json:"mirrors"`
			} `json:"registries"`
		} `json:"machine"`
	}
	if err := json.Unmarshal([]byte(raw), &patch); err != nil {
		t.Fatal(err)
	}
	m := patch.Machine.Registries.Mirrors["docker.io"]
	if len(m.Endpoints) != 1 || m.Endpoints[0] != "https://artifacts.homelab.internal/v2/docker-remote" || !m.OverridePath {
		t.Fatalf("docker.io mirror = %+v", m)
	}
}

// The seal Service resolves through an EndpointSlice, which takes IPs only.
func TestSealServiceAddress(t *testing.T) {
	for addr, ok := range map[string]bool{
		"https://192.168.1.5:8200":           true,
		"https://[fd00::5]:8200":             true,
		"https://seal.homelab.internal:8200": false,
		"http://192.168.1.5:8200":            false,
		"https://192.168.1.5":                false,
	} {
		_, err := mocks.Run(t, func(ctx *pulumi.Context) error { return sealService(ctx, addr) })
		if (err == nil) != ok {
			t.Errorf("sealService(%q): err = %v, want ok = %v", addr, err, ok)
		}
	}
}
