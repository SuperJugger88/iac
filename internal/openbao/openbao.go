// Package openbao configures the cluster OpenBao: KV-v2, the internal PKI CA, Kubernetes auth for External
// Secrets, cert-manager and Raft snapshots, the DNS TSIG key, Salt access (master AppRole, minion token role
// for host certificates), the image signing transit key, and every credential the platform generates itself.
package openbao

import (
	"github.com/pulumi/pulumi-random/sdk/v4/go/random"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/approle"
	vaultk8s "github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kubernetes"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kv"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/pkisecret"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/tokenauth"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/transit"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

// CosignKeyName is the transit key CI signs images with (Cosign `hashivault://homelab-cosign`).
const CosignKeyName = "homelab-cosign"

// PKIRole issues the cluster's certificates (cert-manager).
const PKIRole = "homelab-internal"

// SaltPKIRole issues the certificates of off-cluster hosts, limited to the names in Args.SaltHostNames.
const SaltPKIRole = "salt-hosts"

type Args struct {
	Address          string
	Token            pulumi.StringInput
	KubernetesHost   string
	KubernetesCACert pulumi.StringInput
	InternalDomain   string
	SaltMasterCIDRs  []string
	// Names Salt minions may get certificates for (`vault_pki`), e.g. gitlab.homelab.internal.
	SaltHostNames []string
}

type OpenBao struct {
	pulumi.ResourceState

	Provider   *vault.Provider
	KVPath     pulumi.StringOutput
	RootCACert pulumi.StringOutput
	// PEM public half of the image signing key, for the Kyverno signature policy.
	CosignPublicKey pulumi.StringOutput
	// RustFS root keys: read only by RustFS itself and the storage component.
	RustFSAccessKey pulumi.StringOutput
	RustFSSecretKey pulumi.StringOutput
}

func New(ctx *pulumi.Context, name string, args Args, opts ...pulumi.ResourceOption) (*OpenBao, error) {
	b := &OpenBao{}
	if err := ctx.RegisterComponentResource("homelab:index:OpenBao", name, b, opts...); err != nil {
		return nil, err
	}
	provider, err := vault.NewProvider(ctx, "openbao", &vault.ProviderArgs{
		Address: pulumi.String(args.Address),
		Token:   args.Token,
	}, pulumi.Parent(b))
	if err != nil {
		return nil, err
	}
	b.Provider = provider
	in := []pulumi.ResourceOption{pulumi.Parent(b), pulumi.Provider(provider)}
	policy := func(name, rules string) (*vault.Policy, error) {
		return vault.NewPolicy(ctx, name, &vault.PolicyArgs{Name: pulumi.String(name), Policy: pulumi.String(rules)}, in...)
	}

	kvMount, err := vault.NewMount(ctx, "secret-kv", &vault.MountArgs{
		Path:    pulumi.String("secret"),
		Type:    pulumi.String("kv"),
		Options: pulumi.StringMap{"version": pulumi.String("2")},
	}, in...)
	if err != nil {
		return nil, err
	}
	b.KVPath = kvMount.Path

	pki, err := vault.NewMount(ctx, "internal-pki", &vault.MountArgs{
		Path:                   pulumi.String("pki"),
		Type:                   pulumi.String("pki"),
		DefaultLeaseTtlSeconds: pulumi.Int(86400 * 30),
		MaxLeaseTtlSeconds:     pulumi.Int(86400 * 3650),
	}, in...)
	if err != nil {
		return nil, err
	}
	rootCert, err := pkisecret.NewSecretBackendRootCert(ctx, "internal-root-ca", &pkisecret.SecretBackendRootCertArgs{
		Backend:    pki.Path,
		Type:       pulumi.String("internal"),
		CommonName: pulumi.String(args.InternalDomain + " Root CA"),
		Ttl:        pulumi.String("315360000"),
	}, in...)
	if err != nil {
		return nil, err
	}
	b.RootCACert = rootCert.Certificate
	if _, err := pkisecret.NewSecretBackendRole(ctx, "homelab-internal-pki-role", &pkisecret.SecretBackendRoleArgs{
		Backend:         pki.Path,
		Name:            pulumi.String(PKIRole),
		AllowedDomains:  pulumi.ToStringArray([]string{args.InternalDomain, "svc.cluster.local"}),
		AllowSubdomains: pulumi.Bool(true),
		MaxTtl:          pulumi.String("7776000"),
	}, append(in, pulumi.DependsOn([]pulumi.Resource{rootCert}))...); err != nil {
		return nil, err
	}

	// Kubernetes auth: in-cluster service accounts log in with their own tokens.
	k8sAuth, err := vault.NewAuthBackend(ctx, "kubernetes-auth", &vault.AuthBackendArgs{
		Type: pulumi.String("kubernetes"),
		Path: pulumi.String("kubernetes"),
	}, in...)
	if err != nil {
		return nil, err
	}
	if _, err := vaultk8s.NewAuthBackendConfig(ctx, "kubernetes-auth-config", &vaultk8s.AuthBackendConfigArgs{
		Backend:          k8sAuth.Path,
		KubernetesHost:   pulumi.String(args.KubernetesHost),
		KubernetesCaCert: args.KubernetesCACert,
	}, in...); err != nil {
		return nil, err
	}
	for _, r := range []struct {
		role, namespace, rules string
		ttl                    int
	}{
		{"external-secrets", "external-secrets", `path "secret/data/*" { capabilities = ["read"] }
path "secret/metadata/*" { capabilities = ["read", "list"] }`, 3600},
		{"cert-manager", "cert-manager", `path "pki/sign/` + PKIRole + `" { capabilities = ["create", "update"] }`, 3600},
		{"openbao-snapshot", "openbao", `path "sys/storage/raft/snapshot" { capabilities = ["read"] }`, 600},
	} {
		p, err := policy(r.role, r.rules)
		if err != nil {
			return nil, err
		}
		if _, err := vaultk8s.NewAuthBackendRole(ctx, r.role+"-k8s-role", &vaultk8s.AuthBackendRoleArgs{
			Backend:                       k8sAuth.Path,
			RoleName:                      pulumi.String(r.role),
			BoundServiceAccountNames:      pulumi.ToStringArray([]string{r.role}),
			BoundServiceAccountNamespaces: pulumi.ToStringArray([]string{r.namespace}),
			TokenPolicies:                 pulumi.StringArray{p.Name},
			TokenTtl:                      pulumi.Int(r.ttl),
		}, in...); err != nil {
			return nil, err
		}
	}

	// One TSIG key shared by ExternalDNS (in cluster) and Knot DNS (`provision`, read through Salt pillar).
	tsig, err := random.NewRandomBytes(ctx, "dns-tsig", &random.RandomBytesArgs{Length: pulumi.Int(32)}, pulumi.Parent(b))
	if err != nil {
		return nil, err
	}
	if _, err := kv.NewSecretV2(ctx, "dns-rfc2136", &kv.SecretV2Args{
		Mount:    kvMount.Path,
		Name:     pulumi.String("dns/rfc2136"),
		DataJson: pulumi.JSONMarshal(pulumi.StringMap{"tsig_secret": tsig.Base64}),
	}, in...); err != nil {
		return nil, err
	}

	if err := saltAccess(ctx, args, pki.Path, policy, append(in, pulumi.DependsOn([]pulumi.Resource{rootCert}))); err != nil {
		return nil, err
	}

	// Image signing key: CI signs through transit, so no private key exists outside OpenBao. Losing it only
	// means re-signing with a new key and updating the policy.
	transitMount, err := vault.NewMount(ctx, "transit", &vault.MountArgs{
		Path: pulumi.String("transit"),
		Type: pulumi.String("transit"),
	}, in...)
	if err != nil {
		return nil, err
	}
	cosignKey, err := transit.NewSecretBackendKey(ctx, CosignKeyName, &transit.SecretBackendKeyArgs{
		Backend: transitMount.Path,
		Name:    pulumi.String(CosignKeyName),
		Type:    pulumi.String("ecdsa-p256"),
	}, append(in, pulumi.Protect(true))...)
	if err != nil {
		return nil, err
	}
	b.CosignPublicKey = cosignKey.Keys.ApplyT(func(keys []map[string]string) string {
		if len(keys) == 0 {
			return ""
		}
		return keys[len(keys)-1]["public_key"]
	}).(pulumi.StringOutput)

	if err := b.generateSecrets(ctx, in); err != nil {
		return nil, err
	}
	return b, ctx.RegisterResourceOutputs(b, pulumi.Map{"rootCaCert": b.RootCACert, "cosignPublicKey": b.CosignPublicKey})
}

// saltAccess lets the Salt master read pillar secrets with an AppRole bound to its address, and hand minions
// tokens that may only sign host certificates for SaltHostNames (saltext-vault `vault_pki`): a minion can never
// mint a certificate for a cluster service.
func saltAccess(ctx *pulumi.Context, args Args, pkiPath pulumi.StringInput, policy func(name, rules string) (*vault.Policy, error), in []pulumi.ResourceOption) error {
	if _, err := pkisecret.NewSecretBackendRole(ctx, "salt-hosts-pki-role", &pkisecret.SecretBackendRoleArgs{
		Backend:          pkiPath,
		Name:             pulumi.String(SaltPKIRole),
		AllowedDomains:   pulumi.ToStringArray(args.SaltHostNames),
		AllowBareDomains: pulumi.Bool(true),
		MaxTtl:           pulumi.String("7776000"),
	}, in...); err != nil {
		return err
	}
	minionPolicy, err := policy("salt-minion-pki", `path "pki/roles/`+SaltPKIRole+`" { capabilities = ["read"] }
path "pki/issuer/default" { capabilities = ["read"] }
path "pki/config/urls" { capabilities = ["read"] }
path "pki/sign/`+SaltPKIRole+`" { capabilities = ["update"] }`)
	if err != nil {
		return err
	}
	if _, err := tokenauth.NewAuthBackendRole(ctx, "salt-minion", &tokenauth.AuthBackendRoleArgs{
		RoleName:        pulumi.String("salt-minion"),
		AllowedPolicies: pulumi.StringArray{minionPolicy.Name},
		Orphan:          pulumi.Bool(true),
		TokenMaxTtl:     pulumi.Int(3600),
	}, in...); err != nil {
		return err
	}
	masterPolicy, err := policy("salt-master", `path "secret/data/dns/*" { capabilities = ["read"] }
path "secret/data/sso/gitlab" { capabilities = ["read"] }
path "secret/data/storage/gitlab" { capabilities = ["read"] }
path "auth/token/create/salt-minion" { capabilities = ["update"] }`)
	if err != nil {
		return err
	}
	appRoleAuth, err := vault.NewAuthBackend(ctx, "approle-auth", &vault.AuthBackendArgs{
		Type: pulumi.String("approle"),
		Path: pulumi.String("approle"),
	}, in...)
	if err != nil {
		return err
	}
	// Fixed role ID and no secret ID: the master's address is the credential, so provision commits no secret.
	_, err = approle.NewAuthBackendRole(ctx, "salt-master-approle", &approle.AuthBackendRoleArgs{
		Backend:            appRoleAuth.Path,
		RoleName:           pulumi.String("salt-master"),
		RoleId:             pulumi.String("salt-master"),
		BindSecretId:       pulumi.Bool(false),
		SecretIdBoundCidrs: pulumi.ToStringArray(args.SaltMasterCIDRs),
		TokenBoundCidrs:    pulumi.ToStringArray(args.SaltMasterCIDRs),
		TokenPolicies:      pulumi.StringArray{masterPolicy.Name},
		TokenTtl:           pulumi.Int(600),
	}, in...)
	return err
}
