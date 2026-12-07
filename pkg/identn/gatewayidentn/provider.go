// Package gatewayidentn trusts the identity api-gateway asserts in a signed
// token, so SigNoz does no credential checks of its own.
package gatewayidentn

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/factory"
	"github.com/SigNoz/signoz/pkg/identn"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/valuer"
)

type provider struct {
	config identn.GatewayConfig
	keys   map[string]ed25519.PublicKey // by key ID
}

type claims struct {
	jwt.RegisteredClaims
	Org       string   `json:"org"`
	Email     string   `json:"email"`
	Principal string   `json:"principal"`
	Roles     []string `json:"roles"`
}

func NewFactory() factory.ProviderFactory[identn.IdentN, identn.Config] {
	return factory.NewProviderFactory(factory.MustNewName(authtypes.IdentNProviderGateway.StringValue()), func(ctx context.Context, providerSettings factory.ProviderSettings, config identn.Config) (identn.IdentN, error) {
		return New(config.Gateway)
	})
}

// New loads every *.pem public key in config.KeysDir. A key's ID is the hex of
// the first 8 bytes of its SHA-256, as api-gateway computes it.
func New(config identn.GatewayConfig) (identn.IdentN, error) {
	files, err := filepath.Glob(filepath.Join(config.KeysDir, "*.pem"))
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeInvalidInput, errors.CodeInvalidInput, "list gateway keys")
	}

	keys := map[string]ed25519.PublicKey{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, errors.Wrapf(err, errors.TypeInvalidInput, errors.CodeInvalidInput, "read gateway key %s", f)
		}

		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.Newf(errors.TypeInvalidInput, errors.CodeInvalidInput, "gateway key %s is not PEM", f)
		}

		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		key, ok := k.(ed25519.PublicKey)
		if err != nil || !ok {
			return nil, errors.Newf(errors.TypeInvalidInput, errors.CodeInvalidInput, "gateway key %s is not an Ed25519 public key", f)
		}

		sum := sha256.Sum256(key)
		keys[hex.EncodeToString(sum[:8])] = key
	}

	if len(keys) == 0 {
		return nil, errors.Newf(errors.TypeInvalidInput, errors.CodeInvalidInput, "no gateway keys in %q", config.KeysDir)
	}

	return &provider{config: config, keys: keys}, nil
}

func (provider *provider) Name() authtypes.IdentNProvider {
	return authtypes.IdentNProviderGateway
}

func (provider *provider) Test(r *http.Request) bool {
	return r.Header.Get(provider.config.Header) != ""
}

func (provider *provider) GetIdentity(r *http.Request) (*authtypes.Identity, error) {
	var c claims
	_, err := jwt.ParseWithClaims(r.Header.Get(provider.config.Header), &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if key, ok := provider.keys[kid]; ok {
			return key, nil
		}

		return nil, errors.Newf(errors.TypeUnauthenticated, errors.CodeUnauthenticated, "unknown gateway key %q", kid)
	},
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(provider.config.Issuer),
		jwt.WithAudience(host(r)),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeUnauthenticated, errors.CodeUnauthenticated, "invalid gateway identity")
	}

	// Checked here because the org check after this panics on a malformed ID.
	sub, err := valuer.NewUUID(c.Subject)
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeUnauthenticated, errors.CodeUnauthenticated, "invalid gateway identity subject")
	}

	org, err := valuer.NewUUID(c.Org)
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeUnauthenticated, errors.CodeUnauthenticated, "invalid gateway identity org")
	}

	var email valuer.Email
	if c.Email != "" {
		if email, err = valuer.NewEmail(c.Email); err != nil {
			return nil, errors.Wrapf(err, errors.TypeUnauthenticated, errors.CodeUnauthenticated, "invalid gateway identity email")
		}
	}

	switch c.Principal {
	case "user":
		return authtypes.NewPrincipalUserIdentity(sub, org, email, authtypes.IdentNProviderGateway), nil
	case "service_account":
		return authtypes.NewPrincipalServiceAccountIdentity(sub, org, email, authtypes.IdentNProviderGateway), nil
	}

	return nil, errors.Newf(errors.TypeUnauthenticated, errors.CodeUnauthenticated, "unknown gateway identity principal %q", c.Principal)
}

// host is the request's host without its port, the audience api-gateway signs
// for.
func host(r *http.Request) string {
	h := r.Host
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}

	return strings.ToLower(h)
}
