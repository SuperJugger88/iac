package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes"
	"github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes/apiextensions"
	helmv4 "github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes/helm/v4"
	metav1 "github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes/meta/v1"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/pulumiverse/pulumi-talos/sdk/go/talos/cluster"
	"github.com/pulumiverse/pulumi-talos/sdk/go/talos/machine"
)

type clusterInputs struct {
	clusterName        string
	clusterEndpoint    string
	controlPlaneIPs    []string
	workerIPs          []string
	gitopsRepoURL      string
	loadBalancerCIDR   string
	artifactKeeperHost string
	seal               sealInputs
	// Internal root CA from OpenBao; nil until the platform stage has created it.
	rootCaCert pulumi.StringInput
	// PEM public half of the OpenBao transit signing key; nil until the platform stage has created it.
	cosignPublicKey pulumi.StringInput
}

type clusterOutputs struct {
	kubeconfig  pulumi.Output
	talosCaCert pulumi.Output
	k8s         *kubernetes.Provider
	argocd      pulumi.Resource
}

// argoCDCluster declares the in-cluster destination with the label the `platform` ApplicationSet reads:
// `ready` pulls every Helm chart through Artifact Keeper, `pending` from upstream (bootstrap, before it runs).
func argoCDCluster(ctx *pulumi.Context, out *clusterOutputs, mirrored []pulumi.Resource) error {
	state := "pending"
	if len(mirrored) > 0 {
		state = "ready"
	}
	_, err := apiextensions.NewCustomResource(ctx, "argocd-in-cluster", &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("v1"),
		Kind:       pulumi.String("Secret"),
		Metadata: &metav1.ObjectMetaArgs{
			Name:      pulumi.String("in-cluster"),
			Namespace: pulumi.String("argocd"),
			Labels: pulumi.StringMap{
				"argocd.argoproj.io/secret-type":   pulumi.String("cluster"),
				"homelab.internal/artifact-keeper": pulumi.String(state),
			},
		},
		OtherFields: kubernetes.UntypedArgs{
			"type": pulumi.String("Opaque"),
			"stringData": pulumi.StringMap{
				"name":   pulumi.String("in-cluster"),
				"server": pulumi.String("https://kubernetes.default.svc"),
				"config": pulumi.String(`{"tlsClientConfig":{"insecure":false}}`),
			},
		},
	}, pulumi.Provider(out.k8s), pulumi.DependsOn(append(mirrored, out.argocd)))
	return err
}

// Artifact Keeper remote repository per upstream registry, keyed by the registry containerd pulls from.
var registryRemotes = map[string]string{
	"docker.io":       "docker-remote",
	"ghcr.io":         "ghcr-remote",
	"quay.io":         "quay-remote",
	"registry.k8s.io": "k8s-remote",
	// Dagger engine image and its OCI Helm chart.
	"registry.dagger.io": "dagger-remote",
	// Base images of Dagger modules (gcr.io distroless, Chainguard wolfi), mirrored by the in-cluster engine.
	"gcr.io":  "gcr-remote",
	"cgr.dev": "cgr-remote",
}

// machinePatch disables the default CNI and kube-proxy for Cilium eBPF, raises vm.max_map_count for
// OpenSearch in Artifact Keeper, grants tuppr (`system-upgrade`) Talos API access for rolling upgrades,
// and pulls images through Artifact Keeper; containerd falls back to the upstream registry while the
// mirror is unreachable, so bootstrap works before Artifact Keeper exists.
func machinePatch(artifactKeeperHost string) (string, error) {
	mirrors := map[string]any{}
	for registry, remote := range registryRemotes {
		mirrors[registry] = map[string]any{
			"endpoints":    []string{fmt.Sprintf("https://%s/v2/%s", artifactKeeperHost, remote)},
			"overridePath": true,
		}
	}
	patch, err := json.Marshal(map[string]any{
		"machine": map[string]any{
			"sysctls":    map[string]string{"vm.max_map_count": "262144"},
			"registries": map[string]any{"mirrors": mirrors},
			"features": map[string]any{
				"kubernetesTalosAPIAccess": map[string]any{
					"enabled":                     true,
					"allowedRoles":                []string{"os:admin"},
					"allowedKubernetesNamespaces": []string{"system-upgrade"},
				},
			},
		},
		"cluster": map[string]any{
			"network": map[string]any{"cni": map[string]string{"name": "none"}},
			"proxy":   map[string]bool{"disabled": true},
		},
	})
	return string(patch), err
}

// trustedRootsPatch makes nodes trust the internal CA that serves Artifact Keeper's TLS.
func trustedRootsPatch(caCert pulumi.StringInput) pulumi.StringOutput {
	return caCert.ToStringOutput().ApplyT(func(pem string) string {
		indented := "  " + strings.ReplaceAll(strings.TrimSpace(pem), "\n", "\n  ")
		return "apiVersion: v1alpha1\nkind: TrustedRootsConfig\nname: homelab-internal-ca\ncertificates: |\n" + indented + "\n"
	}).(pulumi.StringOutput)
}

func deployCluster(ctx *pulumi.Context, cfg clusterInputs) (*clusterOutputs, error) {
	if len(cfg.controlPlaneIPs) == 0 {
		return nil, fmt.Errorf("controlPlaneIps must contain at least one IP")
	}

	base, err := machinePatch(cfg.artifactKeeperHost)
	if err != nil {
		return nil, err
	}
	patches := pulumi.StringArray{pulumi.String(base)}
	if cfg.rootCaCert != nil {
		patches = append(patches, trustedRootsPatch(cfg.rootCaCert))
	}

	secrets, err := machine.NewSecrets(ctx, "talos-secrets", nil)
	if err != nil {
		return nil, err
	}

	cpConfig := machine.GetConfigurationOutput(ctx, machine.GetConfigurationOutputArgs{
		ClusterName:     pulumi.String(cfg.clusterName),
		ClusterEndpoint: pulumi.String(cfg.clusterEndpoint),
		MachineType:     pulumi.String("controlplane"),
		MachineSecrets:  secrets.MachineSecrets,
		ConfigPatches:   patches,
	})

	workerConfig := machine.GetConfigurationOutput(ctx, machine.GetConfigurationOutputArgs{
		ClusterName:     pulumi.String(cfg.clusterName),
		ClusterEndpoint: pulumi.String(cfg.clusterEndpoint),
		MachineType:     pulumi.String("worker"),
		MachineSecrets:  secrets.MachineSecrets,
		ConfigPatches:   patches,
	})

	cpApplies := make([]pulumi.Resource, 0, len(cfg.controlPlaneIPs))
	for i, ip := range cfg.controlPlaneIPs {
		apply, err := machine.NewConfigurationApply(ctx, fmt.Sprintf("cp-%d", i), &machine.ConfigurationApplyArgs{
			ClientConfiguration:       secrets.ClientConfiguration,
			MachineConfigurationInput: cpConfig.MachineConfiguration(),
			Node:                      pulumi.String(ip),
		})
		if err != nil {
			return nil, err
		}
		cpApplies = append(cpApplies, apply)
	}

	for i, ip := range cfg.workerIPs {
		if _, err := machine.NewConfigurationApply(ctx, fmt.Sprintf("worker-%d", i), &machine.ConfigurationApplyArgs{
			ClientConfiguration:       secrets.ClientConfiguration,
			MachineConfigurationInput: workerConfig.MachineConfiguration(),
			Node:                      pulumi.String(ip),
		}); err != nil {
			return nil, err
		}
	}

	bootstrap, err := machine.NewBootstrap(ctx, "talos-bootstrap", &machine.BootstrapArgs{
		ClientConfiguration: secrets.ClientConfiguration,
		Node:                pulumi.String(cfg.controlPlaneIPs[0]),
	}, pulumi.DependsOn(cpApplies))
	if err != nil {
		return nil, err
	}

	kubeconfig, err := cluster.NewKubeconfig(ctx, "talos-kubeconfig", &cluster.KubeconfigArgs{
		ClientConfiguration: cluster.KubeconfigClientConfigurationArgs{
			CaCertificate:     secrets.ClientConfiguration.CaCertificate(),
			ClientCertificate: secrets.ClientConfiguration.ClientCertificate(),
			ClientKey:         secrets.ClientConfiguration.ClientKey(),
		},
		Node: pulumi.String(cfg.controlPlaneIPs[0]),
	}, pulumi.DependsOn([]pulumi.Resource{bootstrap}))
	if err != nil {
		return nil, err
	}

	k8sProvider, err := kubernetes.NewProvider(ctx, "talos-k8s", &kubernetes.ProviderArgs{
		Kubeconfig: kubeconfig.KubeconfigRaw,
	})
	if err != nil {
		return nil, err
	}

	// Bootstrap only CNI + Argo CD + root Application; Argo CD ApplicationSets reconcile everything else from `gitops`.
	cilium, err := helmv4.NewChart(ctx, "cilium-bootstrap", &helmv4.ChartArgs{
		Name:      pulumi.String("cilium"),
		Namespace: pulumi.String("kube-system"),
		RepositoryOpts: &helmv4.RepositoryOptsArgs{
			Repo: pulumi.String("https://helm.cilium.io"),
		},
		Chart:   pulumi.String("cilium"),
		Version: pulumi.String("1.20.6"),
		Values: pulumi.Map{
			"kubeProxyReplacement": pulumi.Bool(true),
			"k8sServiceHost":       pulumi.String("localhost"),
			"k8sServicePort":       pulumi.Int(7445),
			"ipam":                 pulumi.Map{"mode": pulumi.String("kubernetes")},
			"cgroup": pulumi.Map{
				"autoMount": pulumi.Map{"enabled": pulumi.Bool(false)},
				"hostRoot":  pulumi.String("/sys/fs/cgroup"),
			},
		},
	}, pulumi.Provider(k8sProvider))
	if err != nil {
		return nil, err
	}

	// LAN addresses for LoadBalancer Services (the Cilium Gateway); announced over L2 by `gitops`.
	if _, err := apiextensions.NewCustomResource(ctx, "lan-pool", &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("cilium.io/v2"),
		Kind:       pulumi.String("CiliumLoadBalancerIPPool"),
		Metadata:   &metav1.ObjectMetaArgs{Name: pulumi.String("lan")},
		OtherFields: kubernetes.UntypedArgs{
			"spec": pulumi.Map{"blocks": pulumi.MapArray{pulumi.Map{"cidr": pulumi.String(cfg.loadBalancerCIDR)}}},
		},
	}, pulumi.Provider(k8sProvider), pulumi.DependsOn([]pulumi.Resource{cilium})); err != nil {
		return nil, err
	}

	openbaoNs, err := apiextensions.NewCustomResource(ctx, "openbao", &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("v1"),
		Kind:       pulumi.String("Namespace"),
		Metadata:   &metav1.ObjectMetaArgs{Name: pulumi.String("openbao")},
	}, pulumi.Provider(k8sProvider), pulumi.DependsOn([]pulumi.Resource{cilium}))
	if err != nil {
		return nil, err
	}
	sealToken, err := configureAutoUnseal(ctx, cfg.seal)
	if err != nil {
		return nil, err
	}
	if _, err := apiextensions.NewCustomResource(ctx, "openbao-seal", &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("v1"),
		Kind:       pulumi.String("Secret"),
		Metadata: &metav1.ObjectMetaArgs{
			Name:      pulumi.String("openbao-seal"),
			Namespace: pulumi.String("openbao"),
		},
		OtherFields: kubernetes.UntypedArgs{
			"type": pulumi.String("Opaque"),
			"stringData": pulumi.Map{
				"token":    sealToken,
				"ca.crt":   pulumi.String(cfg.seal.caCert),
				"seal.hcl": pulumi.String(sealStanza()),
			},
		},
	}, pulumi.Provider(k8sProvider), pulumi.DependsOn([]pulumi.Resource{openbaoNs})); err != nil {
		return nil, err
	}
	if err := sealService(ctx, cfg.seal.address, pulumi.Provider(k8sProvider), pulumi.DependsOn([]pulumi.Resource{openbaoNs})); err != nil {
		return nil, err
	}

	// gitops policy `verify-image-signatures` reads the signing key from here, so a key rotation reaches
	// Kyverno on the next `pulumi up`. The kyverno namespace exists by then: the platform stage needs
	// OpenBao, which Argo CD syncs in the same wave as Kyverno.
	if cfg.cosignPublicKey != nil {
		if _, err := apiextensions.NewCustomResource(ctx, "homelab-cosign", &apiextensions.CustomResourceArgs{
			ApiVersion: pulumi.String("v1"),
			Kind:       pulumi.String("ConfigMap"),
			Metadata: &metav1.ObjectMetaArgs{
				Name:      pulumi.String("homelab-cosign"),
				Namespace: pulumi.String("kyverno"),
			},
			OtherFields: kubernetes.UntypedArgs{
				"data": pulumi.StringMap{"cosign.pub": cfg.cosignPublicKey},
			},
		}, pulumi.Provider(k8sProvider)); err != nil {
			return nil, err
		}
	}

	// Untyped: the typed core/v1 package is 5 MB of generated Go for this single Namespace.
	argocdNs, err := apiextensions.NewCustomResource(ctx, "argocd", &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("v1"),
		Kind:       pulumi.String("Namespace"),
		Metadata:   &metav1.ObjectMetaArgs{Name: pulumi.String("argocd")},
	}, pulumi.Provider(k8sProvider), pulumi.DependsOn([]pulumi.Resource{cilium}))
	if err != nil {
		return nil, err
	}

	argocd, err := helmv4.NewChart(ctx, "argocd-bootstrap", &helmv4.ChartArgs{
		Name:      pulumi.String("argo-cd"),
		Namespace: argocdNs.Metadata.Name(),
		RepositoryOpts: &helmv4.RepositoryOptsArgs{
			Repo: pulumi.String("https://argoproj.github.io/argo-helm"),
		},
		Chart:   pulumi.String("argo-cd"),
		Version: pulumi.String("10.20.12"),
		Values: pulumi.Map{
			"dex": pulumi.Map{"enabled": pulumi.Bool(false)},
			"configs": pulumi.Map{
				"params": pulumi.Map{
					"applicationsetcontroller.enable.progressive.syncs": pulumi.String("true"),
				},
			},
		},
	}, pulumi.Provider(k8sProvider))
	if err != nil {
		return nil, err
	}

	// Sole owner of the root Application: `gitops` never declares it, so the two never fight over it.
	if _, err := apiextensions.NewCustomResource(ctx, "homelab-root-app", &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("argoproj.io/v1alpha1"),
		Kind:       pulumi.String("Application"),
		Metadata: &metav1.ObjectMetaArgs{
			Name:      pulumi.String("homelab"),
			Namespace: pulumi.String("argocd"),
		},
		OtherFields: kubernetes.UntypedArgs{
			"spec": pulumi.Map{
				"project":     pulumi.String("default"),
				"destination": pulumi.Map{"server": pulumi.String("https://kubernetes.default.svc"), "namespace": pulumi.String("argocd")},
				"source": pulumi.Map{
					"repoURL":        pulumi.String(cfg.gitopsRepoURL),
					"targetRevision": pulumi.String("main"),
					"path":           pulumi.String("appsets"),
				},
				"syncPolicy": pulumi.Map{
					"automated":   pulumi.Map{"prune": pulumi.Bool(true), "selfHeal": pulumi.Bool(true)},
					"syncOptions": pulumi.ToStringArray([]string{"ServerSideApply=true"}),
				},
			},
		},
	}, pulumi.Provider(k8sProvider), pulumi.DependsOn([]pulumi.Resource{argocd})); err != nil {
		return nil, err
	}

	return &clusterOutputs{
		kubeconfig:  pulumi.ToSecret(kubeconfig.KubeconfigRaw),
		talosCaCert: pulumi.ToSecret(secrets.ClientConfiguration.CaCertificate()),
		k8s:         k8sProvider,
		argocd:      argocd,
	}, nil
}
