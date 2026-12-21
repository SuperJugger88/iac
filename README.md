# iac

Foundation bootstrap and stateful API configuration with **Pulumi** (Go).

Kubernetes manifests cannot create a cluster before Kubernetes exists, nor can they call Zitadel's gRPC API
or OpenBao's auth/PKI APIs without leaking generated client secrets. Pulumi owns those two boundaries and
hands everything else to `gitops`:

1. **Cluster bootstrap (`enableCluster=true`, [`cluster.go`](cluster.go)):** Talos Linux machine secrets,
   controlplane/worker configs (Cilium CNI-less, `vm.max_map_count=262144`), etcd bootstrap, initial Cilium +
   Argo CD (with ApplicationSet progressive syncs enabled), and the root `homelab` `Application` pointing at `gitops/appsets`.
2. **Identity & Secrets (`enablePlatform=true`, [`openbao.go`](openbao.go), [`sso.go`](sso.go)):**
   OpenBao KV-v2, internal PKI CA, Kubernetes auth for ESO/cert-manager, and Zitadel OIDC + SAML v2 clients
   (Argo CD, Grafana, Backstage, Artifact Keeper, OpenBao, Kargo PKCE) written straight into OpenBao `secret/sso/*`.
3. **GitHub CI wiring (`enableGitHub=true`, [`github.go`](github.go)):** sets `DAGGER_ENGINE` (in-cluster
   Dagger for self-hosted ARC runners) and Artifact Keeper proxy variables across the homelab repositories.

## Verify

```sh
mise install
dagger check --env ci   # go build/test, golangci-lint, staticcheck, Trivy, zizmor
```
