package main

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type unitMocks struct {
	mu      sync.Mutex
	created []string
}

func (m *unitMocks) NewResource(args pulumi.MockResourceArgs) (string, resource.PropertyMap, error) {
	m.mu.Lock()
	m.created = append(m.created, args.TypeToken+":"+args.Name)
	m.mu.Unlock()

	outs := args.Inputs.Copy()
	switch args.TypeToken {
	case "talos:machine/secrets:Secrets":
		outs["clientConfiguration"] = resource.NewObjectProperty(resource.PropertyMap{
			"caCertificate":     resource.NewStringProperty("test-ca"),
			"clientCertificate": resource.NewStringProperty("test-cert"),
			"clientKey":         resource.NewStringProperty("test-key"),
		})
		outs["machineSecrets"] = resource.NewObjectProperty(resource.PropertyMap{})
	case "talos:cluster/kubeconfig:Kubeconfig":
		outs["kubeconfigRaw"] = resource.NewStringProperty("apiVersion: v1\nkind: Config\n")
	case "vault:pkisecret/secretBackendRootCert:SecretBackendRootCert":
		outs["certificate"] = resource.NewStringProperty("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----")
	case "random:index/randomBytes:RandomBytes":
		outs["base64"] = resource.NewStringProperty("dGVzdA==")
	case "random:index/randomPassword:RandomPassword":
		outs["result"] = resource.NewStringProperty("pw-" + args.Name)
	case "vault:transit/secretBackendKey:SecretBackendKey":
		outs["keys"] = resource.NewArrayProperty([]resource.PropertyValue{
			resource.NewObjectProperty(resource.PropertyMap{"public_key": resource.NewStringProperty("-----BEGIN PUBLIC KEY-----\nv1\n-----END PUBLIC KEY-----")}),
		})
	case "vault:index/token:Token":
		outs["clientToken"] = resource.NewStringProperty("s.autounseal")
	case "zitadel:index/applicationOidc:ApplicationOidc":
		outs["clientId"] = resource.NewStringProperty("cid-" + args.Name)
		outs["clientSecret"] = resource.NewStringProperty("csec-" + args.Name)
	}
	return args.Name + "-id", outs, nil
}

func (m *unitMocks) Call(args pulumi.MockCallArgs) (resource.PropertyMap, error) {
	if args.Token == "talos:machine/getConfiguration:getConfiguration" {
		return resource.PropertyMap{
			"machineConfiguration": resource.NewStringProperty("version: v1alpha1"),
		}, nil
	}
	return resource.PropertyMap{}, nil
}

func TestStackModules(t *testing.T) {
	mocks := &unitMocks{}
	err := pulumi.RunErr(func(ctx *pulumi.Context) error {
		cluster, err := deployCluster(ctx, clusterInputs{
			clusterName:        "homelab",
			clusterEndpoint:    "https://10.0.0.10:6443",
			controlPlaneIPs:    []string{"10.0.0.10"},
			workerIPs:          []string{"10.0.0.11"},
			gitopsRepoURL:      "https://github.com/superjugger88/gitops.git",
			loadBalancerCIDR:   "10.0.0.240/28",
			artifactKeeperHost: "artifacts.homelab.internal",
			seal:               sealInputs{address: "https://192.168.1.5:8200", token: pulumi.String("s.seal"), caCertFile: "/dev/null"},
			rootCaCert:         pulumi.String("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----"),
			cosignPublicKey:    pulumi.String("-----BEGIN PUBLIC KEY-----\nv1\n-----END PUBLIC KEY-----"),
		})
		if err != nil {
			return err
		}

		bao, err := configureOpenBao(ctx, openBaoInputs{
			address:          "https://bao.homelab.internal",
			token:            pulumi.String("s.test"),
			kubernetesHost:   "https://kubernetes.default.svc",
			kubernetesCaCert: pulumi.String("ca"),
			internalDomain:   "homelab.internal",
			saltMasterCIDRs:  []string{"10.0.0.5/32"},
			githubOwner:      "SuperJugger88",
		})
		if err != nil {
			return err
		}

		sso, err := configureSSO(ctx, ssoInputs{
			zitadelDomain:         "auth.homelab.internal",
			zitadelJwtProfileJSON: pulumi.String(`{"type":"application"}`),
			orgID:                 "1",
			internalDomain:        "homelab.internal",
			openbaoProvider:       bao.provider,
			kvMountPath:           bao.kvPath,
			rootCaCert:            bao.rootCaCert,
			samlApps: []samlClientSpec{
				{Name: "example-saml", EntityID: "https://sp.homelab.internal/metadata", AcsURL: "https://sp.homelab.internal/acs"},
			},
		})
		if err != nil {
			return err
		}

		mirrors, err := configureArtifactKeeper(ctx, artifactKeeperInputs{
			host:             "artifacts.homelab.internal",
			token:            pulumi.String("ak-token"),
			zitadelDomain:    "auth.homelab.internal",
			oidcClientID:     sso.artifactKeeperClientID,
			oidcClientSecret: sso.artifactKeeperClientSecret,
			githubOwner:      "SuperJugger88",
		})
		if err != nil {
			return err
		}
		generated, err := seedPlatformSecrets(ctx, bao)
		if err != nil {
			return err
		}
		if err := configureObjectStorage(ctx, objectStorageInputs{
			endpoint:        "s3.homelab.internal:443",
			rootAccessKey:   generated.rustfsAccessKey,
			rootSecretKey:   generated.rustfsSecretKey,
			openbaoProvider: bao.provider,
			kvMountPath:     bao.kvPath,
		}); err != nil {
			return err
		}
		if err := argoCDCluster(ctx, cluster, mirrors); err != nil {
			return err
		}

		return configureGitHubCI(ctx, githubInputs{
			owner:              "SuperJugger88",
			repositories:       []string{"ci-flow", "gitops", "iac", "provision"},
			daggerEngine:       "tcp://dagger-engine.dagger.svc.cluster.local:1234",
			runnerLabel:        arcRunnerLabel,
			artifactKeeperHost: "artifacts.homelab.internal",
			openbaoAddress:     "http://openbao.openbao.svc.cluster.local:8200",
		})
	}, pulumi.WithMocks("homelab-iac", "test", mocks))
	if err != nil {
		t.Fatalf("stack synthesis failed: %v", err)
	}
	if len(mocks.created) < 40 {
		t.Fatalf("expected >= 40 synthesized resources across cluster/openbao/sso/github, got %d", len(mocks.created))
	}
}

// A Talos mirror or a virtual member naming a repository Artifact Keeper lacks answers 404 on every pull.
func TestArtifactKeeperRepositoriesResolve(t *testing.T) {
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
	for registry, key := range registryRemotes {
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

func TestDeployClusterRejectsEmptyControlPlane(t *testing.T) {
	err := pulumi.RunErr(func(ctx *pulumi.Context) error {
		_, err := deployCluster(ctx, clusterInputs{clusterName: "homelab"})
		return err
	}, pulumi.WithMocks("homelab-iac", "test", &unitMocks{}))
	if err == nil {
		t.Fatal("expected error when controlPlaneIps is empty")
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
		err := pulumi.RunErr(func(ctx *pulumi.Context) error {
			return sealService(ctx, addr)
		}, pulumi.WithMocks("homelab-iac", "test", &unitMocks{}))
		if (err == nil) != ok {
			t.Errorf("sealService(%q): err = %v, want ok = %v", addr, err, ok)
		}
	}
}
