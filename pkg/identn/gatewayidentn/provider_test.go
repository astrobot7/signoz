package gatewayidentn

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SigNoz/signoz/pkg/identn"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
)

func TestGetIdentity(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "k.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))
	sum := sha256.Sum256(pub)
	kid := hex.EncodeToString(sum[:8])

	p, err := New(identn.GatewayConfig{Enabled: true, Header: "X-Signoz-Identity", KeysDir: dir, Issuer: "api-gateway"})
	require.NoError(t, err)

	const user, org = "0196a0b8-0000-7000-8000-000000000001", "0196a0b8-0000-7000-8000-000000000002"
	sign := func(edit func(*claims, *jwt.Token)) string {
		c := claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: "api-gateway", Audience: jwt.ClaimStrings{"t1.us.signoz.cloud"}, Subject: user,
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			},
			Org: org, Email: "a@b.io", Principal: "user",
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, &c)
		tok.Header["kid"] = kid
		if edit != nil {
			edit(&c, tok)
		}
		s, err := tok.SignedString(key)
		require.NoError(t, err)

		return s
	}

	tests := []struct {
		name  string
		token string
		host  string
		want  authtypes.Principal
	}{
		{"User_Resolves", sign(nil), "T1.us.signoz.cloud:443", authtypes.PrincipalUser},
		{"ServiceAccount_Resolves", sign(func(c *claims, _ *jwt.Token) { c.Principal = "service_account" }), "t1.us.signoz.cloud", authtypes.PrincipalServiceAccount},
		{"NoEmail_Rejected", sign(func(c *claims, _ *jwt.Token) { c.Principal = "service_account"; c.Email = "" }), "t1.us.signoz.cloud", authtypes.Principal{}},
		{"InvalidRole_Rejected", sign(func(c *claims, _ *jwt.Token) { c.Roles = []string{"Admin"} }), "t1.us.signoz.cloud", authtypes.Principal{}},
		{"OtherTenantHost_Rejected", sign(nil), "t2.us.signoz.cloud", authtypes.Principal{}},
		{"Expired_Rejected", sign(func(c *claims, _ *jwt.Token) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute)) }), "t1.us.signoz.cloud", authtypes.Principal{}},
		{"UnknownKey_Rejected", sign(func(_ *claims, tok *jwt.Token) { tok.Header["kid"] = "nope" }), "t1.us.signoz.cloud", authtypes.Principal{}},
		{"OtherIssuer_Rejected", sign(func(c *claims, _ *jwt.Token) { c.Issuer = "someone" }), "t1.us.signoz.cloud", authtypes.Principal{}},
		{"MalformedOrg_Rejected", sign(func(c *claims, _ *jwt.Token) { c.Org = "acme" }), "t1.us.signoz.cloud", authtypes.Principal{}},
		{"Garbage_Rejected", "not-a-token", "t1.us.signoz.cloud", authtypes.Principal{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/v1/dashboards", nil)
			r.Host = tt.host
			r.Header.Set("X-Signoz-Identity", tt.token)
			require.True(t, p.Test(r))

			id, err := p.GetIdentity(r)
			if tt.want == (authtypes.Principal{}) {
				assert.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, id.Principal)
			got := id.UserID
			if tt.want == authtypes.PrincipalServiceAccount {
				got = id.ServiceAccountID
			}
			assert.Equal(t, user, got.StringValue())
			assert.Equal(t, org, id.OrgID.StringValue())
		})
	}
}

func TestGetIdentity_KeyAddedLater(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) ed25519.PrivateKey {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(pub)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))

		return key
	}

	write("old.pem")
	p, err := New(identn.GatewayConfig{Enabled: true, Header: "X-Signoz-Identity", KeysDir: dir, Issuer: "api-gateway"})
	require.NoError(t, err)

	next := write("next.pem")
	sum := sha256.Sum256(next.Public().(ed25519.PublicKey))
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, &claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "api-gateway", Audience: jwt.ClaimStrings{"t1.us.signoz.cloud"}, Subject: "0196a0b8-0000-7000-8000-000000000001",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
		Org: "0196a0b8-0000-7000-8000-000000000002", Email: "a@b.io", Principal: "user",
	})
	tok.Header["kid"] = hex.EncodeToString(sum[:8])
	signed, err := tok.SignedString(next)
	require.NoError(t, err)

	r := httptest.NewRequest("GET", "/api/v1/dashboards", nil)
	r.Host = "t1.us.signoz.cloud"
	r.Header.Set("X-Signoz-Identity", signed)

	_, err = p.GetIdentity(r)
	assert.Error(t, err, "keys were just loaded, so an unknown key ID doesn't reread them yet")

	p.loaded = time.Now().Add(-reloadEvery)
	_, err = p.GetIdentity(r)
	assert.NoError(t, err, "the key added since is picked up")
}
