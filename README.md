# iac

Foundation bootstrap and stateful API configuration with **Pulumi** (TypeScript).

Kubernetes manifests cannot create a cluster before Kubernetes exists, nor can they call Zitadel's gRPC API
or OpenBao's auth/PKI APIs without leaking generated client secrets. Pulumi owns those two boundaries and
hands everything else to `gitops`:

1. **Cluster bootstrap (`enableCluster=true`, [`src/cluster.ts`](src/cluster.ts)):** Talos Linux machine secrets,
   controlplane/worker configs (Cilium CNI-less, `vm.max_map_count=262144`), etcd bootstrap, initial Cilium +
   Argo CD, and the root `homelab` `Application` pointing at `gitops`.
2. **Identity & Secrets (`enablePlatform=true`, [`src/openbao.ts`](src/openbao.ts), [`src/sso.ts`](src/sso.ts)):**
   OpenBao KV-v2, internal PKI CA, Kubernetes auth for ESO/cert-manager, and Zitadel OIDC + SAML v2 clients
   (Argo CD, Grafana, Backstage, Artifact Keeper, OpenBao, Kargo PKCE) written straight into OpenBao `secret/sso/*`.
3. **GitHub CI wiring (`enableGitHub=true`, [`src/github.ts`](src/github.ts)):** sets `DAGGER_ENGINE` (in-cluster
   Dagger for self-hosted ARC runners) and Artifact Keeper proxy variables across the homelab repositories.

## Verify

```sh
mise install && npm install
npm run typecheck
```
