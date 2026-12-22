package cluster

import (
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes"
	"github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes/apiextensions"
	metav1 "github.com/pulumi/pulumi-kubernetes/sdk/v4/go/kubernetes/meta/v1"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/jwt"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/transit"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/superjugger88/iac/internal/gitlab"
)

// SealArgs reach the seal OpenBao outside the cluster (provision role `seal`); Address is
// `https://<ip>:8200`, an IP since Knot DNS starts after the cluster OpenBao.
type SealArgs struct {
	Address    string
	Token      pulumi.StringInput
	CACertFile string
	CACert     string
	// GitLab (e.g. https://gitlab.homelab.internal) and the project path of `iac` (e.g. homelab/iac), whose
	// protected pipelines may decrypt stack secrets with role gitlab.PulumiRole. Needs the platform's
	// RootCACert, which GitLab's certificate chains to; empty skips it.
	CIIssuer  string
	CIProject string
}

const (
	unsealKeyName = "homelab-unseal"
	// Encrypts the secrets inside both stacks' state (`pulumi stack change-secrets-provider hashivault://homelab-pulumi`).
	stateKeyName = "homelab-pulumi"
	// sealServiceName names the seal host inside the cluster and in its certificate (no IP SAN).
	sealServiceName = "openbao-seal"
	sealServerName  = sealServiceName + ".openbao.svc"
)

// sealStanza is loaded by the cluster OpenBao as a second `-config` file; the token arrives as BAO_TOKEN.
func sealStanza() string {
	return `seal "transit" {
  address     = "https://` + sealServerName + `:8200"
  mount_path  = "transit/"
  key_name    = "` + unsealKeyName + `"
  tls_ca_cert = "/openbao/seal/ca.crt"
}
`
}

// autoUnseal creates the transit keys on the seal OpenBao and a periodic token that may only
// encrypt/decrypt with the unseal key. The cluster OpenBao renews the token itself; the key never leaves the seal host.
func autoUnseal(ctx *pulumi.Context, args SealArgs, rootCACert string, parent pulumi.ResourceOption) (pulumi.StringOutput, error) {
	provider, err := vault.NewProvider(ctx, "openbao-seal", &vault.ProviderArgs{
		Address:       pulumi.String(args.Address),
		Token:         args.Token,
		CaCertFile:    pulumi.String(args.CACertFile),
		TlsServerName: pulumi.String(sealServerName),
	}, parent)
	if err != nil {
		return pulumi.StringOutput{}, err
	}
	opts := []pulumi.ResourceOption{parent, pulumi.Provider(provider)}

	mount, err := vault.NewMount(ctx, "seal-transit", &vault.MountArgs{
		Path: pulumi.String("transit"),
		Type: pulumi.String("transit"),
	}, opts...)
	if err != nil {
		return pulumi.StringOutput{}, err
	}

	// Losing either key makes the data it encrypts unrecoverable: the cluster OpenBao, the secrets in Pulumi state.
	for _, name := range []string{unsealKeyName, stateKeyName} {
		if _, err := transit.NewSecretBackendKey(ctx, name, &transit.SecretBackendKeyArgs{
			Backend: mount.Path,
			Name:    pulumi.String(name),
		}, append(opts, pulumi.Protect(true))...); err != nil {
			return pulumi.StringOutput{}, err
		}
	}

	policy, err := vault.NewPolicy(ctx, "openbao-autounseal", &vault.PolicyArgs{
		Name: pulumi.String("openbao-autounseal"),
		Policy: pulumi.String(`path "transit/encrypt/` + unsealKeyName + `" { capabilities = ["update"] }
path "transit/decrypt/` + unsealKeyName + `" { capabilities = ["update"] }`),
	}, opts...)
	if err != nil {
		return pulumi.StringOutput{}, err
	}

	token, err := vault.NewToken(ctx, "openbao-autounseal", &vault.TokenArgs{
		DisplayName: pulumi.String("openbao-autounseal"),
		Policies:    pulumi.StringArray{policy.Name},
		Period:      pulumi.String("768h"),
		NoParent:    pulumi.Bool(true),
		Renewable:   pulumi.Bool(true),
	}, opts...)
	if err != nil {
		return pulumi.StringOutput{}, err
	}
	if args.CIIssuer != "" && rootCACert != "" {
		if err := pulumiCI(ctx, args, rootCACert, opts); err != nil {
			return pulumi.StringOutput{}, err
		}
	}
	return token.ClientToken, nil
}

// pulumiCI lets protected pipelines of `iac` decrypt and encrypt stack secrets for `pulumi preview` and
// drift runs, through a GitLab ID token with audience `openbao-seal`; nothing else on the seal host.
func pulumiCI(ctx *pulumi.Context, args SealArgs, rootCACert string, opts []pulumi.ResourceOption) error {
	policy, err := vault.NewPolicy(ctx, gitlab.PulumiRole, &vault.PolicyArgs{
		Name: pulumi.String(gitlab.PulumiRole),
		Policy: pulumi.String(`path "transit/encrypt/` + stateKeyName + `" { capabilities = ["update"] }
path "transit/decrypt/` + stateKeyName + `" { capabilities = ["update"] }`),
	}, opts...)
	if err != nil {
		return err
	}
	backend, err := jwt.NewAuthBackend(ctx, "seal-jwt-gitlab", &jwt.AuthBackendArgs{
		Path:               pulumi.String("jwt"),
		Type:               pulumi.String("jwt"),
		OidcDiscoveryUrl:   pulumi.String(args.CIIssuer),
		OidcDiscoveryCaPem: pulumi.String(rootCACert),
		BoundIssuer:        pulumi.String(args.CIIssuer),
	}, opts...)
	if err != nil {
		return err
	}
	_, err = jwt.NewAuthBackendRole(ctx, gitlab.PulumiRole, &jwt.AuthBackendRoleArgs{
		Backend:        backend.Path,
		RoleName:       pulumi.String(gitlab.PulumiRole),
		RoleType:       pulumi.String("jwt"),
		UserClaim:      pulumi.String("project_path"),
		BoundAudiences: pulumi.ToStringArray([]string{"openbao-seal"}),
		BoundClaims: pulumi.StringMap{
			"project_path":  pulumi.String(args.CIProject),
			"ref_protected": pulumi.String("true"),
		},
		TokenPolicies: pulumi.StringArray{policy.Name},
		TokenTtl:      pulumi.Int(3600),
		TokenMaxTtl:   pulumi.Int(3600),
	}, opts...)
	return err
}

// sealService maps `openbao-seal.openbao.svc` onto the seal host's IP: the cluster OpenBao unseals and
// VictoriaMetrics scrapes through one name that the seal certificate carries.
func sealService(ctx *pulumi.Context, address string, opts ...pulumi.ResourceOption) error {
	u, err := url.Parse(address)
	if err != nil {
		return fmt.Errorf("sealAddress: %w", err)
	}
	ip := net.ParseIP(u.Hostname())
	port, perr := strconv.Atoi(u.Port())
	if u.Scheme != "https" || ip == nil || perr != nil {
		return fmt.Errorf("sealAddress %q: want https://<ip>:<port>", address)
	}
	family := "IPv4"
	if ip.To4() == nil {
		family = "IPv6"
	}
	labels := pulumi.StringMap{"app.kubernetes.io/name": pulumi.String(sealServiceName)}
	svc, err := apiextensions.NewCustomResource(ctx, sealServiceName, &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("v1"),
		Kind:       pulumi.String("Service"),
		Metadata:   &metav1.ObjectMetaArgs{Name: pulumi.String(sealServiceName), Namespace: pulumi.String("openbao"), Labels: labels},
		OtherFields: kubernetes.UntypedArgs{
			"spec": pulumi.Map{"ports": pulumi.MapArray{pulumi.Map{"name": pulumi.String("https"), "port": pulumi.Int(8200), "targetPort": pulumi.Int(port)}}},
		},
	}, opts...)
	if err != nil {
		return err
	}
	_, err = apiextensions.NewCustomResource(ctx, sealServiceName+"-host", &apiextensions.CustomResourceArgs{
		ApiVersion: pulumi.String("discovery.k8s.io/v1"),
		Kind:       pulumi.String("EndpointSlice"),
		Metadata: &metav1.ObjectMetaArgs{
			Name:      pulumi.String(sealServiceName + "-host"),
			Namespace: pulumi.String("openbao"),
			Labels:    pulumi.StringMap{"kubernetes.io/service-name": pulumi.String(sealServiceName)},
		},
		OtherFields: kubernetes.UntypedArgs{
			"addressType": pulumi.String(family),
			"endpoints":   pulumi.MapArray{pulumi.Map{"addresses": pulumi.StringArray{pulumi.String(ip.String())}}},
			"ports":       pulumi.MapArray{pulumi.Map{"name": pulumi.String("https"), "port": pulumi.Int(port), "protocol": pulumi.String("TCP")}},
		},
	}, append(opts, pulumi.DependsOn([]pulumi.Resource{svc}))...)
	return err
}
