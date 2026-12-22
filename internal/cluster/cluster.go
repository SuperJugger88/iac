// Package cluster bootstraps the Talos Linux cluster: machine configs (image pulls through Artifact Keeper,
// internal CA trust, tuppr Talos API access), Cilium with the LAN LoadBalancer pool, OpenBao transit
// auto-unseal, Argo CD with the root `homelab` Application, and the in-cluster values the platform stack
// produces. Steady-state workloads belong to gitops, never here.
package cluster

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

	"github.com/superjugger88/iac/internal/mirrors"
)

type Args struct {
	Name               string
	Endpoint           string
	ControlPlaneIPs    []string
	WorkerIPs          []string
	GitopsRepoURL      string
	LoadBalancerCIDR   string
	ArtifactKeeperHost string
	Seal               SealArgs

	// Outputs of the platform stack, empty until it has run.
	RootCACert      string
	CosignPublicKey string
	// Artifact Keeper serves its remotes: the platform ApplicationSet then pulls every chart through them.
	ArtifactKeeperReady bool
}

type Cluster struct {
	pulumi.ResourceState

	Kubeconfig  pulumi.StringOutput
	TalosCACert pulumi.StringOutput
}

func New(ctx *pulumi.Context, name string, args Args, opts ...pulumi.ResourceOption) (*Cluster, error) {
	if len(args.ControlPlaneIPs) == 0 {
		return nil, fmt.Errorf("controlPlaneIps must contain at least one IP")
	}
	c := &Cluster{}
	if err := ctx.RegisterComponentResource("homelab:index:Cluster", name, c, opts...); err != nil {
		return nil, err
	}
	parent := pulumi.Parent(c)

	base, err := machinePatch(args.ArtifactKeeperHost)
	if err != nil {
		return nil, err
	}
	patches := pulumi.StringArray{pulumi.String(base)}
	if args.RootCACert != "" {
		patches = append(patches, pulumi.String(trustedRootsPatch(args.RootCACert)))
	}

	secrets, err := machine.NewSecrets(ctx, "talos-secrets", nil, parent)
	if err != nil {
		return nil, err
	}
	machineConfig := func(machineType string) machine.GetConfigurationResultOutput {
		return machine.GetConfigurationOutput(ctx, machine.GetConfigurationOutputArgs{
			ClusterName:     pulumi.String(args.Name),
			ClusterEndpoint: pulumi.String(args.Endpoint),
			MachineType:     pulumi.String(machineType),
			MachineSecrets:  secrets.MachineSecrets,
			ConfigPatches:   patches,
		}, pulumi.Parent(c))
	}
	cpConfig, workerConfig := machineConfig("controlplane"), machineConfig("worker")

	cpApplies := make([]pulumi.Resource, 0, len(args.ControlPlaneIPs))
	for i, ip := range args.ControlPlaneIPs {
		apply, err := machine.NewConfigurationApply(ctx, fmt.Sprintf("cp-%d", i), &machine.ConfigurationApplyArgs{
			ClientConfiguration:       secrets.ClientConfiguration,
			MachineConfigurationInput: cpConfig.MachineConfiguration(),
			Node:                      pulumi.String(ip),
		}, parent)
		if err != nil {
			return nil, err
		}
		cpApplies = append(cpApplies, apply)
	}
	for i, ip := range args.WorkerIPs {
		if _, err := machine.NewConfigurationApply(ctx, fmt.Sprintf("worker-%d", i), &machine.ConfigurationApplyArgs{
			ClientConfiguration:       secrets.ClientConfiguration,
			MachineConfigurationInput: workerConfig.MachineConfiguration(),
			Node:                      pulumi.String(ip),
		}, parent); err != nil {
			return nil, err
		}
	}

	bootstrap, err := machine.NewBootstrap(ctx, "talos-bootstrap", &machine.BootstrapArgs{
		ClientConfiguration: secrets.ClientConfiguration,
		Node:                pulumi.String(args.ControlPlaneIPs[0]),
	}, parent, pulumi.DependsOn(cpApplies))
	if err != nil {
		return nil, err
	}
	kubeconfig, err := cluster.NewKubeconfig(ctx, "talos-kubeconfig", &cluster.KubeconfigArgs{
		ClientConfiguration: cluster.KubeconfigClientConfigurationArgs{
			CaCertificate:     secrets.ClientConfiguration.CaCertificate(),
			ClientCertificate: secrets.ClientConfiguration.ClientCertificate(),
			ClientKey:         secrets.ClientConfiguration.ClientKey(),
		},
		Node: pulumi.String(args.ControlPlaneIPs[0]),
	}, parent, pulumi.DependsOn([]pulumi.Resource{bootstrap}))
	if err != nil {
		return nil, err
	}

	k8sProvider, err := kubernetes.NewProvider(ctx, "talos-k8s", &kubernetes.ProviderArgs{
		Kubeconfig: kubeconfig.KubeconfigRaw,
	}, parent)
	if err != nil {
		return nil, err
	}
	k8s := func(extra ...pulumi.ResourceOption) []pulumi.ResourceOption {
		return append([]pulumi.ResourceOption{parent, pulumi.Provider(k8sProvider)}, extra...)
	}
	// Untyped: the typed core/v1 package is 5 MB of generated Go for a handful of objects.
	object := func(name, apiVersion, kind, namespace string, fields kubernetes.UntypedArgs, opts ...pulumi.ResourceOption) (*apiextensions.CustomResource, error) {
		meta := &metav1.ObjectMetaArgs{Name: pulumi.String(name)}
		if namespace != "" {
			meta.Namespace = pulumi.String(namespace)
		}
		return apiextensions.NewCustomResource(ctx, name, &apiextensions.CustomResourceArgs{
			ApiVersion:  pulumi.String(apiVersion),
			Kind:        pulumi.String(kind),
			Metadata:    meta,
			OtherFields: fields,
		}, k8s(opts...)...)
	}

	// Bootstrap only CNI + Argo CD + root Application; Argo CD ApplicationSets reconcile everything else from `gitops`.
	cilium, err := helmv4.NewChart(ctx, "cilium-bootstrap", &helmv4.ChartArgs{
		Name:           pulumi.String("cilium"),
		Namespace:      pulumi.String("kube-system"),
		RepositoryOpts: &helmv4.RepositoryOptsArgs{Repo: pulumi.String("https://helm.cilium.io")},
		Chart:          pulumi.String("cilium"),
		Version:        pulumi.String("1.20.6"),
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
	}, k8s()...)
	if err != nil {
		return nil, err
	}
	afterCilium := pulumi.DependsOn([]pulumi.Resource{cilium})

	// LAN addresses for LoadBalancer Services (the Cilium Gateway); announced over L2 by `gitops`.
	if _, err := object("lan", "cilium.io/v2", "CiliumLoadBalancerIPPool", "", kubernetes.UntypedArgs{
		"spec": pulumi.Map{"blocks": pulumi.MapArray{pulumi.Map{"cidr": pulumi.String(args.LoadBalancerCIDR)}}},
	}, afterCilium); err != nil {
		return nil, err
	}

	openbaoNs, err := object("openbao", "v1", "Namespace", "", nil, afterCilium)
	if err != nil {
		return nil, err
	}
	sealToken, err := autoUnseal(ctx, args.Seal, args.RootCACert, parent)
	if err != nil {
		return nil, err
	}
	afterOpenbaoNs := pulumi.DependsOn([]pulumi.Resource{openbaoNs})
	if _, err := object("openbao-seal", "v1", "Secret", "openbao", kubernetes.UntypedArgs{
		"type": pulumi.String("Opaque"),
		"stringData": pulumi.Map{
			"token":    sealToken,
			"ca.crt":   pulumi.String(args.Seal.CACert),
			"seal.hcl": pulumi.String(sealStanza()),
		},
	}, afterOpenbaoNs); err != nil {
		return nil, err
	}
	if err := sealService(ctx, args.Seal.Address, k8s(afterOpenbaoNs)...); err != nil {
		return nil, err
	}

	// gitops policy `verify-image-signatures` reads the signing key from here, so a key rotation reaches
	// Kyverno on the next `pulumi up`. The kyverno namespace exists by then: the platform stack needs
	// OpenBao, which Argo CD syncs in the same wave as Kyverno.
	if args.CosignPublicKey != "" {
		if _, err := object("homelab-cosign", "v1", "ConfigMap", "kyverno", kubernetes.UntypedArgs{
			"data": pulumi.StringMap{"cosign.pub": pulumi.String(args.CosignPublicKey)},
		}); err != nil {
			return nil, err
		}
	}

	argocdNs, err := object("argocd", "v1", "Namespace", "", nil, afterCilium)
	if err != nil {
		return nil, err
	}
	argocd, err := helmv4.NewChart(ctx, "argocd-bootstrap", &helmv4.ChartArgs{
		Name:           pulumi.String("argo-cd"),
		Namespace:      argocdNs.Metadata.Name(),
		RepositoryOpts: &helmv4.RepositoryOptsArgs{Repo: pulumi.String("https://argoproj.github.io/argo-helm")},
		Chart:          pulumi.String("argo-cd"),
		Version:        pulumi.String("10.20.12"),
		Values: pulumi.Map{
			"dex": pulumi.Map{"enabled": pulumi.Bool(false)},
			"configs": pulumi.Map{
				"params": pulumi.Map{"applicationsetcontroller.enable.progressive.syncs": pulumi.String("true")},
			},
		},
	}, k8s()...)
	if err != nil {
		return nil, err
	}
	afterArgoCD := pulumi.DependsOn([]pulumi.Resource{argocd})

	// Sole owner of the root Application: `gitops` never declares it, so the two never fight over it.
	if _, err := object("homelab", "argoproj.io/v1alpha1", "Application", "argocd", kubernetes.UntypedArgs{
		"spec": pulumi.Map{
			"project":     pulumi.String("default"),
			"destination": pulumi.Map{"server": pulumi.String("https://kubernetes.default.svc"), "namespace": pulumi.String("argocd")},
			"source": pulumi.Map{
				"repoURL":        pulumi.String(args.GitopsRepoURL),
				"targetRevision": pulumi.String("main"),
				"path":           pulumi.String("appsets"),
			},
			"syncPolicy": pulumi.Map{
				"automated":   pulumi.Map{"prune": pulumi.Bool(true), "selfHeal": pulumi.Bool(true)},
				"syncOptions": pulumi.ToStringArray([]string{"ServerSideApply=true"}),
			},
		},
	}, afterArgoCD); err != nil {
		return nil, err
	}

	// The in-cluster destination the `platform` ApplicationSet selects: `ready` pulls every Helm chart
	// through Artifact Keeper, `pending` from upstream (bootstrap, before Artifact Keeper runs).
	mirror := "pending"
	if args.ArtifactKeeperReady {
		mirror = "ready"
	}
	if _, err := apiextensions.NewCustomResource(ctx, "argocd-in-cluster", &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("v1"),
		Kind:       pulumi.String("Secret"),
		Metadata: &metav1.ObjectMetaArgs{
			Name:      pulumi.String("in-cluster"),
			Namespace: pulumi.String("argocd"),
			Labels: pulumi.StringMap{
				"argocd.argoproj.io/secret-type":   pulumi.String("cluster"),
				"homelab.internal/artifact-keeper": pulumi.String(mirror),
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
	}, k8s(afterArgoCD)...); err != nil {
		return nil, err
	}

	c.Kubeconfig = pulumi.ToSecret(kubeconfig.KubeconfigRaw).(pulumi.StringOutput)
	c.TalosCACert = pulumi.ToSecret(secrets.ClientConfiguration.CaCertificate()).(pulumi.StringOutput)
	return c, ctx.RegisterResourceOutputs(c, pulumi.Map{"kubeconfig": c.Kubeconfig, "talosCaCert": c.TalosCACert})
}

// machinePatch disables the default CNI and kube-proxy for Cilium eBPF, raises vm.max_map_count for
// OpenSearch in Artifact Keeper, grants tuppr (`system-upgrade`) Talos API access for rolling upgrades,
// and pulls images through Artifact Keeper; containerd falls back to the upstream registry while the
// mirror is unreachable, so bootstrap works before Artifact Keeper exists.
func machinePatch(artifactKeeperHost string) (string, error) {
	registryMirrors := map[string]any{}
	for registry, remote := range mirrors.RegistryRemotes {
		registryMirrors[registry] = map[string]any{
			"endpoints":    []string{fmt.Sprintf("https://%s/v2/%s", artifactKeeperHost, remote)},
			"overridePath": true,
		}
	}
	patch, err := json.Marshal(map[string]any{
		"machine": map[string]any{
			"sysctls":    map[string]string{"vm.max_map_count": "262144"},
			"registries": map[string]any{"mirrors": registryMirrors},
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
func trustedRootsPatch(pem string) string {
	indented := "  " + strings.ReplaceAll(strings.TrimSpace(pem), "\n", "\n  ")
	return "apiVersion: v1alpha1\nkind: TrustedRootsConfig\nname: homelab-internal-ca\ncertificates: |\n" + indented + "\n"
}
