package openbao

import (
	"encoding/json"

	"github.com/pulumi/pulumi-random/sdk/v4/go/random"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kv"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

const pgHost = "platform-pg-rw.database.svc.cluster.local:5432"

// WriteKV stores data as one KV-v2 secret at path, encrypted in state.
func (b *OpenBao) WriteKV(ctx *pulumi.Context, name, path string, data pulumi.StringMap, opts ...pulumi.ResourceOption) error {
	payload := data.ToStringMapOutput().ApplyT(func(d map[string]string) (string, error) {
		j, err := json.Marshal(d)
		return string(j), err
	}).(pulumi.StringOutput)
	_, err := kv.NewSecretV2(ctx, name, &kv.SecretV2Args{
		Mount:    b.KVPath,
		Name:     pulumi.String(path),
		DataJson: pulumi.ToSecret(payload).(pulumi.StringOutput),
	}, append(opts, pulumi.Provider(b.Provider))...)
	return err
}

// generateSecrets writes every platform credential nothing outside the cluster issues to OpenBao KV for
// External Secrets. Only third-party credentials stay manual (README "Manual inputs").
func (b *OpenBao) generateSecrets(ctx *pulumi.Context, in []pulumi.ResourceOption) error {
	parent := pulumi.Parent(b)
	newPassword := func(name string, length int, opts ...pulumi.ResourceOption) (pulumi.StringOutput, error) {
		p, err := random.NewRandomPassword(ctx, name, &random.RandomPasswordArgs{
			Length:  pulumi.Int(length),
			Special: pulumi.Bool(false), // embedded unencoded in DSNs and URLs
		}, append(opts, parent)...)
		if err != nil {
			return pulumi.StringOutput{}, err
		}
		return p.Result, nil
	}

	pw := map[string]pulumi.StringOutput{}
	for _, name := range []string{"zitadel", "backstage", "artifact-keeper", "artifact-keeper-jwt", "dependency-track-admin", "robusta-signing", "rustfs-root"} {
		var err error
		if pw[name], err = newPassword(name, 40); err != nil {
			return err
		}
	}
	// Encrypts Zitadel's data at rest: a new value makes the existing database unreadable.
	masterkey, err := newPassword("zitadel-masterkey", 32, pulumi.Protect(true))
	if err != nil {
		return err
	}
	accountID, err := random.NewRandomUuid(ctx, "robusta-account-id", nil, parent)
	if err != nil {
		return err
	}

	dsn := func(user, database string, password pulumi.StringOutput) pulumi.StringOutput {
		return pulumi.Sprintf("postgresql://%s:%s@%s/%s?sslmode=require", user, password, pgHost, database)
	}
	rustfsAccessKey := pulumi.String("homelab-root").ToStringOutput()
	for path, data := range map[string]pulumi.StringMap{
		"database/platform-pg": {
			"zitadel_password":         pw["zitadel"],
			"backstage_password":       pw["backstage"],
			"artifact_keeper_password": pw["artifact-keeper"],
		},
		"zitadel/bootstrap": {
			"masterkey":    masterkey,
			"postgres_dsn": dsn("zitadel", "zitadel", pw["zitadel"]),
		},
		"backstage/runtime": {"POSTGRES_PASSWORD": pw["backstage"]},
		"artifact-keeper/runtime": {
			"DATABASE_URL": dsn("artifact_keeper", "artifact_keeper", pw["artifact-keeper"]),
			"JWT_SECRET":   pw["artifact-keeper-jwt"],
			// The bundled Dependency-Track logs in to `dependency_track` as the same role.
			"POSTGRES_PASSWORD":               pw["artifact-keeper"],
			"DEPENDENCY_TRACK_ADMIN_PASSWORD": pw["dependency-track-admin"],
		},
		"observability/robusta": {
			"ROBUSTA_SIGNING_KEY": pw["robusta-signing"],
			"ROBUSTA_ACCOUNT_ID":  accountID.Result,
		},
		"storage/rustfs": {
			"RUSTFS_ACCESS_KEY": rustfsAccessKey,
			"RUSTFS_SECRET_KEY": pw["rustfs-root"],
		},
	} {
		if err := b.WriteKV(ctx, "generated-"+path, path, data, parent); err != nil {
			return err
		}
	}
	b.RustFSAccessKey = rustfsAccessKey
	b.RustFSSecretKey = pulumi.ToSecret(pw["rustfs-root"]).(pulumi.StringOutput)
	return nil
}
