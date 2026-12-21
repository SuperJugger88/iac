// Package mirrors names the Artifact Keeper remote that proxies each upstream container registry: Talos
// containerd mirrors pull through these keys, and Artifact Keeper declares a remote under each.
package mirrors

// RegistryRemotes maps the registry containerd pulls from onto its Artifact Keeper remote.
var RegistryRemotes = map[string]string{
	"docker.io":       "docker-remote",
	"ghcr.io":         "ghcr-remote",
	"quay.io":         "quay-remote",
	"registry.k8s.io": "k8s-remote",
	// Dagger engine image and its OCI Helm chart.
	"registry.dagger.io": "dagger-remote",
	// Base images of Dagger modules (gcr.io distroless, Chainguard wolfi), mirrored by the in-cluster engine.
	"gcr.io":  "gcr-remote",
	"cgr.dev": "cgr-remote",
	// GitLab Runner and its helper image (gitops `gitlab-runner`).
	"registry.gitlab.com": "gitlab-registry-remote",
}
