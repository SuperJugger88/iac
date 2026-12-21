# AGENTS.md

Foundation and stateful API configuration with **Pulumi** (Go):

- `cluster.go` — Talos Linux nodes (registry mirrors via Artifact Keeper, internal CA trust, tuppr Talos API access),
  `kubeconfig`, Cilium + LoadBalancer IP pool, OpenBao static unseal key, Argo CD and the root `homelab` `Application`
  (`appsets/`), which only Pulumi owns.
  Do not deploy steady-state Kubernetes workloads here: once `homelab` exists, `gitops` ApplicationSets own them.
- `openbao.go` — OpenBao KV-v2, PKI internal CA, Kubernetes auth roles (External Secrets, cert-manager, Raft snapshots),
  DNS TSIG key (`secret/dns/rfc2136`) and the Salt master AppRole.
- `sso.go` — Zitadel project, OIDC & SAML v2 clients; writes generated client secrets straight into OpenBao KV.
- `github.go` — GitHub Actions variables (`DAGGER_ENGINE` and Artifact Keeper package proxies).
- Verify before committing: `dagger check --env ci` (runs `go`, `golangci-lint`, `staticcheck`, Trivy, zizmor).
