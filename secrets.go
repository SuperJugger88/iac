package main

import (
	"encoding/json"
	"fmt"

	"github.com/pulumi/pulumi-random/sdk/v4/go/random"
	"github.com/pulumi/pulumi-vault/sdk/v7/go/vault/kv"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

type platformSecrets struct {
	rustfsAccessKey pulumi.StringOutput
	rustfsSecretKey pulumi.StringOutput
}

const pgHost = "platform-pg-rw.database.svc.cluster.local:5432"

// seedPlatformSecrets generates every platform credential nothing outside the cluster issues and writes
// it to OpenBao KV for External Secrets. Only third-party credentials stay manual (README "Manual inputs").
func seedPlatformSecrets(ctx *pulumi.Context, bao *openBaoOutputs) (*platformSecrets, error) {
	newPassword := func(name string, length int, opts ...pulumi.ResourceOption) (pulumi.StringOutput, error) {
		p, err := random.NewRandomPassword(ctx, name, &random.RandomPasswordArgs{
			Length:  pulumi.Int(length),
			Special: pulumi.Bool(false), // embedded unencoded in DSNs and URLs
		}, opts...)
		if err != nil {
			return pulumi.StringOutput{}, err
		}
		return p.Result, nil
	}

	pw := map[string]pulumi.StringOutput{}
	for _, name := range []string{"zitadel", "backstage", "artifact-keeper", "artifact-keeper-jwt", "dependency-track-admin", "robusta-signing", "rustfs-root"} {
		var err error
		if pw[name], err = newPassword(name, 40); err != nil {
			return nil, err
		}
	}
	// Encrypts Zitadel's data at rest: a new value makes the existing database unreadable.
	masterkey, err := newPassword("zitadel-masterkey", 32, pulumi.Protect(true))
	if err != nil {
		return nil, err
	}
	accountID, err := random.NewRandomUuid(ctx, "robusta-account-id", nil)
	if err != nil {
		return nil, err
	}

	dsn := func(user, database string, password pulumi.StringOutput) pulumi.StringOutput {
		return pulumi.Sprintf("postgresql://%s:%s@%s/%s?sslmode=require", user, password, pgHost, database)
	}
	entries := map[string]map[string]pulumi.StringOutput{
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
			"RUSTFS_ACCESS_KEY": pulumi.String("homelab-root").ToStringOutput(),
			"RUSTFS_SECRET_KEY": pw["rustfs-root"],
		},
	}
	for path, data := range entries {
		m := pulumi.StringMap{}
		for k, v := range data {
			m[k] = v
		}
		payload := m.ToStringMapOutput().ApplyT(func(d map[string]string) (string, error) {
			b, err := json.Marshal(d)
			return string(b), err
		}).(pulumi.StringOutput)
		if _, err := kv.NewSecretV2(ctx, fmt.Sprintf("generated-%s", path), &kv.SecretV2Args{
			Mount:    bao.kvPath,
			Name:     pulumi.String(path),
			DataJson: pulumi.ToSecret(payload).(pulumi.StringOutput),
		}, pulumi.Provider(bao.provider)); err != nil {
			return nil, err
		}
	}
	return &platformSecrets{
		rustfsAccessKey: pulumi.String("homelab-root").ToStringOutput(),
		rustfsSecretKey: pulumi.ToSecret(pw["rustfs-root"]).(pulumi.StringOutput),
	}, nil
}
