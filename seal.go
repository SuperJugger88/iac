package main

import (
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/transit"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

// sealInputs reach the seal OpenBao outside the cluster (provision role `seal`).
type sealInputs struct {
	address    string
	token      pulumi.StringInput
	caCertFile string
	caCert     string
}

const unsealKeyName = "homelab-unseal"

// sealStanza is loaded by the cluster OpenBao as a second `-config` file; the token arrives as BAO_TOKEN.
func sealStanza(address string) string {
	return `seal "transit" {
  address     = "` + address + `"
  mount_path  = "transit/"
  key_name    = "` + unsealKeyName + `"
  tls_ca_cert = "/openbao/seal/ca.crt"
}
`
}

// configureAutoUnseal creates the transit key on the seal OpenBao and a periodic token that may only
// encrypt/decrypt with it. The cluster OpenBao renews the token itself; the key never leaves the seal host.
func configureAutoUnseal(ctx *pulumi.Context, cfg sealInputs) (pulumi.StringOutput, error) {
	provider, err := vault.NewProvider(ctx, "openbao-seal", &vault.ProviderArgs{
		Address:    pulumi.String(cfg.address),
		Token:      cfg.token,
		CaCertFile: pulumi.String(cfg.caCertFile),
	})
	if err != nil {
		return pulumi.StringOutput{}, err
	}

	mount, err := vault.NewMount(ctx, "seal-transit", &vault.MountArgs{
		Path: pulumi.String("transit"),
		Type: pulumi.String("transit"),
	}, pulumi.Provider(provider))
	if err != nil {
		return pulumi.StringOutput{}, err
	}

	// Losing this key makes the cluster OpenBao's data unrecoverable.
	if _, err := transit.NewSecretBackendKey(ctx, unsealKeyName, &transit.SecretBackendKeyArgs{
		Backend: mount.Path,
		Name:    pulumi.String(unsealKeyName),
	}, pulumi.Provider(provider), pulumi.Protect(true)); err != nil {
		return pulumi.StringOutput{}, err
	}

	policy, err := vault.NewPolicy(ctx, "openbao-autounseal", &vault.PolicyArgs{
		Name: pulumi.String("openbao-autounseal"),
		Policy: pulumi.String(`path "transit/encrypt/` + unsealKeyName + `" { capabilities = ["update"] }
path "transit/decrypt/` + unsealKeyName + `" { capabilities = ["update"] }`),
	}, pulumi.Provider(provider))
	if err != nil {
		return pulumi.StringOutput{}, err
	}

	token, err := vault.NewToken(ctx, "openbao-autounseal", &vault.TokenArgs{
		DisplayName: pulumi.String("openbao-autounseal"),
		Policies:    pulumi.StringArray{policy.Name},
		Period:      pulumi.String("768h"),
		NoParent:    pulumi.Bool(true),
		Renewable:   pulumi.Bool(true),
	}, pulumi.Provider(provider))
	if err != nil {
		return pulumi.StringOutput{}, err
	}
	return token.ClientToken, nil
}
