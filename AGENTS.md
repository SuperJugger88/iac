# AGENTS.md

Foundation and stateful API configuration with **Pulumi** (Go):

- `cluster.go` — Talos Linux nodes (registry mirrors via Artifact Keeper, internal CA trust, tuppr Talos API access),
  `kubeconfig`, Cilium + LoadBalancer IP pool, the `openbao-seal` Secret, Argo CD and the root `homelab` `Application`
  (`appsets/`), which only Pulumi owns.
- `seal.go` — transit unseal key and encrypt/decrypt-only token on the seal OpenBao (`provision` role `seal`),
  and the `openbao-seal` Service that names it in the cluster; the unseal key never enters the cluster.
  Do not deploy steady-state Kubernetes workloads here: once `homelab` exists, `gitops` ApplicationSets own them.
- `openbao.go` — OpenBao KV-v2, PKI internal CA, Kubernetes auth roles (External Secrets, cert-manager, Raft snapshots),
  DNS TSIG key (`secret/dns/rfc2136`), the Salt master AppRole, and the Cosign transit key with its GitHub OIDC
  (JWT) sign-only role.
- `sso.go` — Zitadel project, roles, the `groupsClaim` Action, OIDC & SAML v2 clients; writes generated client
  secrets straight into OpenBao KV.
- `artifactkeeper.go` — Artifact Keeper projects, remote/hosted/virtual repositories, Zitadel SSO groups, GitHub
  Actions OIDC mappings, token policy. Every proxy cache is declared here, never clicked in the UI; a new HTTP
  chart repository in `gitops/appsets/platform.yaml` needs its entry in `helmUpstreams`.
- `storage.go` — RustFS users and bucket policies (one per S3 writer, plus Crossplane), keys into OpenBao KV.
- `secrets.go` — every credential the platform generates itself, written to OpenBao KV; only third-party
  credentials are seeded by hand.
- `sdks/` — generated Pulumi SDKs of the Artifact Keeper and RustFS Terraform providers (`packages` in `Pulumi.yaml`):
  regenerate with `pulumi package add`, then `go mod tidy` inside the SDK; never edit by hand.
- `github.go` — GitHub Actions variables (`DAGGER_ENGINE`, Artifact Keeper package and Trivy DB proxies, OpenBao
  signing key and JWT role). Never put signing keys into GitHub secrets: CI signs through OpenBao transit.
- Verify before committing: `dagger check --env ci` (runs `go`, `golangci-lint`, `staticcheck`, Trivy, zizmor).
