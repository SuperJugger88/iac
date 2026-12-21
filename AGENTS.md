# AGENTS.md

Foundation and stateful API configuration with **Pulumi** (TypeScript):

- `src/cluster.ts` — Talos Linux nodes, `kubeconfig`, Cilium + Argo CD + root App-of-Apps handoff.
  Do not deploy steady-state Kubernetes workloads here: once `homelab` `Application` exists, `gitops` owns them.
- `src/openbao.ts` — OpenBao KV-v2, PKI internal CA, Kubernetes auth roles for External Secrets & cert-manager.
- `src/sso.ts` — Zitadel project, OIDC & SAML v2 clients; writes generated client secrets straight into OpenBao KV.
- `src/github.ts` — GitHub Actions variables (`DAGGER_ENGINE` and Artifact Keeper package proxies).
- Verify before committing: `npm run typecheck`.
