package main

import (
	"github.com/pulumi/pulumi-random/sdk/v4/go/random"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/approle"
	vaultk8s "github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kubernetes"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kv"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/pkisecret"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type openBaoInputs struct {
	address          string
	token            pulumi.StringInput
	kubernetesHost   string
	kubernetesCaCert pulumi.StringInput
	internalDomain   string
	saltMasterCIDRs  []string
}

type openBaoOutputs struct {
	provider   *vault.Provider
	kvPath     pulumi.StringOutput
	rootCaCert pulumi.StringOutput
}

func configureOpenBao(ctx *pulumi.Context, cfg openBaoInputs) (*openBaoOutputs, error) {
	provider, err := vault.NewProvider(ctx, "openbao", &vault.ProviderArgs{
		Address: pulumi.String(cfg.address),
		Token:   cfg.token,
	})
	if err != nil {
		return nil, err
	}

	kvMount, err := vault.NewMount(ctx, "secret-kv", &vault.MountArgs{
		Path:    pulumi.String("secret"),
		Type:    pulumi.String("kv"),
		Options: pulumi.StringMap{"version": pulumi.String("2")},
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	esoPolicy, err := vault.NewPolicy(ctx, "external-secrets-read", &vault.PolicyArgs{
		Name: pulumi.String("external-secrets"),
		Policy: pulumi.String(`path "secret/data/*" { capabilities = ["read"] }
path "secret/metadata/*" { capabilities = ["read", "list"] }`),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	pki, err := vault.NewMount(ctx, "internal-pki", &vault.MountArgs{
		Path:                   pulumi.String("pki"),
		Type:                   pulumi.String("pki"),
		DefaultLeaseTtlSeconds: pulumi.Int(86400 * 30),
		MaxLeaseTtlSeconds:     pulumi.Int(86400 * 3650),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	rootCert, err := pkisecret.NewSecretBackendRootCert(ctx, "internal-root-ca", &pkisecret.SecretBackendRootCertArgs{
		Backend:    pki.Path,
		Type:       pulumi.String("internal"),
		CommonName: pulumi.String(cfg.internalDomain + " Root CA"),
		Ttl:        pulumi.String("315360000"),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	if _, err := pkisecret.NewSecretBackendRole(ctx, "homelab-internal-pki-role", &pkisecret.SecretBackendRoleArgs{
		Backend:         pki.Path,
		Name:            pulumi.String("homelab-internal"),
		AllowedDomains:  pulumi.ToStringArray([]string{cfg.internalDomain, "svc.cluster.local"}),
		AllowSubdomains: pulumi.Bool(true),
		MaxTtl:          pulumi.String("7776000"),
	}, pulumi.Provider(provider), pulumi.DependsOn([]pulumi.Resource{rootCert})); err != nil {
		return nil, err
	}

	certManagerPolicy, err := vault.NewPolicy(ctx, "cert-manager-pki", &vault.PolicyArgs{
		Name:   pulumi.String("cert-manager"),
		Policy: pulumi.String(`path "pki/sign/homelab-internal" { capabilities = ["create", "update"] }`),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	k8sAuth, err := vault.NewAuthBackend(ctx, "kubernetes-auth", &vault.AuthBackendArgs{
		Type: pulumi.String("kubernetes"),
		Path: pulumi.String("kubernetes"),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	if _, err := vaultk8s.NewAuthBackendConfig(ctx, "kubernetes-auth-config", &vaultk8s.AuthBackendConfigArgs{
		Backend:          k8sAuth.Path,
		KubernetesHost:   pulumi.String(cfg.kubernetesHost),
		KubernetesCaCert: cfg.kubernetesCaCert,
	}, pulumi.Provider(provider)); err != nil {
		return nil, err
	}

	if _, err := vaultk8s.NewAuthBackendRole(ctx, "eso-k8s-role", &vaultk8s.AuthBackendRoleArgs{
		Backend:                       k8sAuth.Path,
		RoleName:                      pulumi.String("external-secrets"),
		BoundServiceAccountNames:      pulumi.ToStringArray([]string{"external-secrets"}),
		BoundServiceAccountNamespaces: pulumi.ToStringArray([]string{"external-secrets"}),
		TokenPolicies:                 pulumi.StringArray{esoPolicy.Name},
		TokenTtl:                      pulumi.Int(3600),
	}, pulumi.Provider(provider)); err != nil {
		return nil, err
	}

	if _, err := vaultk8s.NewAuthBackendRole(ctx, "cert-manager-k8s-role", &vaultk8s.AuthBackendRoleArgs{
		Backend:                       k8sAuth.Path,
		RoleName:                      pulumi.String("cert-manager"),
		BoundServiceAccountNames:      pulumi.ToStringArray([]string{"cert-manager"}),
		BoundServiceAccountNamespaces: pulumi.ToStringArray([]string{"cert-manager"}),
		TokenPolicies:                 pulumi.StringArray{certManagerPolicy.Name},
		TokenTtl:                      pulumi.Int(3600),
	}, pulumi.Provider(provider)); err != nil {
		return nil, err
	}

	snapshotPolicy, err := vault.NewPolicy(ctx, "openbao-snapshot", &vault.PolicyArgs{
		Name:   pulumi.String("openbao-snapshot"),
		Policy: pulumi.String(`path "sys/storage/raft/snapshot" { capabilities = ["read"] }`),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}

	if _, err := vaultk8s.NewAuthBackendRole(ctx, "openbao-snapshot-k8s-role", &vaultk8s.AuthBackendRoleArgs{
		Backend:                       k8sAuth.Path,
		RoleName:                      pulumi.String("openbao-snapshot"),
		BoundServiceAccountNames:      pulumi.ToStringArray([]string{"openbao-snapshot"}),
		BoundServiceAccountNamespaces: pulumi.ToStringArray([]string{"openbao"}),
		TokenPolicies:                 pulumi.StringArray{snapshotPolicy.Name},
		TokenTtl:                      pulumi.Int(600),
	}, pulumi.Provider(provider)); err != nil {
		return nil, err
	}

	// One TSIG key shared by ExternalDNS (in cluster) and Knot DNS (`provision`, read through Salt pillar).
	tsig, err := random.NewRandomBytes(ctx, "dns-tsig", &random.RandomBytesArgs{Length: pulumi.Int(32)})
	if err != nil {
		return nil, err
	}
	if _, err := kv.NewSecretV2(ctx, "dns-rfc2136", &kv.SecretV2Args{
		Mount:    kvMount.Path,
		Name:     pulumi.String("dns/rfc2136"),
		DataJson: pulumi.JSONMarshal(pulumi.StringMap{"tsig_secret": tsig.Base64}),
	}, pulumi.Provider(provider)); err != nil {
		return nil, err
	}

	saltPolicy, err := vault.NewPolicy(ctx, "salt-master", &vault.PolicyArgs{
		Name:   pulumi.String("salt-master"),
		Policy: pulumi.String(`path "secret/data/dns/*" { capabilities = ["read"] }`),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}
	appRoleAuth, err := vault.NewAuthBackend(ctx, "approle-auth", &vault.AuthBackendArgs{
		Type: pulumi.String("approle"),
		Path: pulumi.String("approle"),
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, err
	}
	// Fixed role ID and no secret ID: the master's address is the credential, so provision commits no secret.
	if _, err := approle.NewAuthBackendRole(ctx, "salt-master-approle", &approle.AuthBackendRoleArgs{
		Backend:            appRoleAuth.Path,
		RoleName:           pulumi.String("salt-master"),
		RoleId:             pulumi.String("salt-master"),
		BindSecretId:       pulumi.Bool(false),
		SecretIdBoundCidrs: pulumi.ToStringArray(cfg.saltMasterCIDRs),
		TokenBoundCidrs:    pulumi.ToStringArray(cfg.saltMasterCIDRs),
		TokenPolicies:      pulumi.StringArray{saltPolicy.Name},
		TokenTtl:           pulumi.Int(600),
	}, pulumi.Provider(provider)); err != nil {
		return nil, err
	}

	return &openBaoOutputs{
		provider:   provider,
		kvPath:     kvMount.Path,
		rootCaCert: rootCert.Certificate,
	}, nil
}
