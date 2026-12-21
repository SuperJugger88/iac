package main

import (
	"fmt"

	"github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes"
	"github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes/apiextensions"
	helmv4 "github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes/helm/v4"
	metav1 "github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes/meta/v1"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/pulumiverse/pulumi-talos/sdk/go/talos/cluster"
	"github.com/pulumiverse/pulumi-talos/sdk/go/talos/machine"
)

type clusterInputs struct {
	clusterName     string
	clusterEndpoint string
	controlPlaneIPs []string
	workerIPs       []string
	gitopsRepoURL   string
}

type clusterOutputs struct {
	kubeconfig  pulumi.Output
	talosCaCert pulumi.Output
}

// Disables default CNI and kube-proxy for Cilium eBPF, and raises vm.max_map_count for OpenSearch in Artifact Keeper.
const talosBasePatch = `{
  "machine": {
    "sysctls": {
      "vm.max_map_count": "262144"
    }
  },
  "cluster": {
    "network": { "cni": { "name": "none" } },
    "proxy": { "disabled": true }
  }
}`

func deployCluster(ctx *pulumi.Context, cfg clusterInputs) (*clusterOutputs, error) {
	if len(cfg.controlPlaneIPs) == 0 {
		return nil, fmt.Errorf("controlPlaneIps must contain at least one IP")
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
		ConfigPatches:   pulumi.ToStringArray([]string{talosBasePatch}),
	})

	workerConfig := machine.GetConfigurationOutput(ctx, machine.GetConfigurationOutputArgs{
		ClusterName:     pulumi.String(cfg.clusterName),
		ClusterEndpoint: pulumi.String(cfg.clusterEndpoint),
		MachineType:     pulumi.String("worker"),
		MachineSecrets:  secrets.MachineSecrets,
		ConfigPatches:   pulumi.ToStringArray([]string{talosBasePatch}),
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
	}, nil
}
