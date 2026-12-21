import * as k8s from "@pulumi/kubernetes";
import * as pulumi from "@pulumi/pulumi";
import * as talos from "@pulumiverse/talos";

export interface ClusterInputs {
  clusterName: string;
  clusterEndpoint: string;
  controlPlaneIps: string[];
  workerIps: string[];
  gitopsRepoUrl: string;
}

const talosBasePatch = JSON.stringify({
  machine: {
    sysctls: {
      // Required by OpenSearch inside Artifact Keeper.
      "vm.max_map_count": "262144",
    },
  },
  cluster: {
    network: { cni: { name: "none" } },
    proxy: { disabled: true },
  },
});

export function deployCluster(cfg: ClusterInputs) {
  const secrets = new talos.machine.Secrets("talos-secrets", {});

  const cpConfig = talos.machine.getConfigurationOutput({
    clusterName: cfg.clusterName,
    clusterEndpoint: cfg.clusterEndpoint,
    machineType: "controlplane",
    machineSecrets: secrets.machineSecrets,
    configPatches: [talosBasePatch],
  });

  const workerConfig = talos.machine.getConfigurationOutput({
    clusterName: cfg.clusterName,
    clusterEndpoint: cfg.clusterEndpoint,
    machineType: "worker",
    machineSecrets: secrets.machineSecrets,
    configPatches: [talosBasePatch],
  });

  const cpApplies = cfg.controlPlaneIps.map(
    (ip, i) =>
      new talos.machine.ConfigurationApply(`cp-${i}`, {
        clientConfiguration: secrets.clientConfiguration,
        machineConfigurationInput: cpConfig.machineConfiguration,
        node: ip,
      }),
  );

  cfg.workerIps.map(
    (ip, i) =>
      new talos.machine.ConfigurationApply(`worker-${i}`, {
        clientConfiguration: secrets.clientConfiguration,
        machineConfigurationInput: workerConfig.machineConfiguration,
        node: ip,
      }),
  );

  const bootstrap = new talos.machine.Bootstrap(
    "talos-bootstrap",
    {
      clientConfiguration: secrets.clientConfiguration,
      node: cfg.controlPlaneIps[0],
    },
    { dependsOn: cpApplies },
  );

  const kubeconfig = new talos.cluster.Kubeconfig(
    "talos-kubeconfig",
    {
      clientConfiguration: secrets.clientConfiguration,
      node: cfg.controlPlaneIps[0],
    },
    { dependsOn: [bootstrap] },
  );

  const k8sProvider = new k8s.Provider("talos-k8s", {
    kubeconfig: kubeconfig.kubeconfigRaw,
  });

  // Bootstrap only CNI + Argo CD + root App-of-Apps; Argo CD reconciles everything else from `gitops`.
  const cilium = new k8s.helm.v3.Release(
    "cilium-bootstrap",
    {
      name: "cilium",
      namespace: "kube-system",
      repositoryOpts: { repo: "https://helm.cilium.io" },
      chart: "cilium",
      version: "1.20.6",
      values: {
        kubeProxyReplacement: true,
        k8sServiceHost: "localhost",
        k8sServicePort: 7445,
        ipam: { mode: "kubernetes" },
        cgroup: { autoMount: { enabled: false }, hostRoot: "/sys/fs/cgroup" },
      },
    },
    { provider: k8sProvider },
  );

  const argocdNs = new k8s.core.v1.Namespace(
    "argocd",
    { metadata: { name: "argocd" } },
    { provider: k8sProvider, dependsOn: [cilium] },
  );

  const argocd = new k8s.helm.v3.Release(
    "argocd-bootstrap",
    {
      name: "argo-cd",
      namespace: argocdNs.metadata.name,
      repositoryOpts: { repo: "https://argoproj.github.io/argo-helm" },
      chart: "argo-cd",
      version: "10.20.12",
      values: { dex: { enabled: false } },
    },
    { provider: k8sProvider },
  );

  new k8s.apiextensions.CustomResource(
    "homelab-root-app",
    {
      apiVersion: "argoproj.io/v1alpha1",
      kind: "Application",
      metadata: { name: "homelab", namespace: "argocd" },
      spec: {
        project: "default",
        destination: { server: "https://kubernetes.default.svc", namespace: "argocd" },
        source: { repoURL: cfg.gitopsRepoUrl, targetRevision: "main", path: "apps" },
        syncPolicy: {
          automated: { prune: true, selfHeal: true },
          syncOptions: ["ServerSideApply=true"],
        },
      },
    },
    { provider: k8sProvider, dependsOn: [argocd] },
  );

  return {
    kubeconfig: pulumi.secret(kubeconfig.kubeconfigRaw),
    talosconfig: pulumi.secret(secrets.clientConfiguration.caCertificate),
  };
}
