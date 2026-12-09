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
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/factory"
	"github.com/SigNoz/signoz/pkg/identn"
	"github.com/SigNoz/signoz/pkg/modules/organization"
	"github.com/SigNoz/signoz/pkg/modules/serviceaccount"
	"github.com/SigNoz/signoz/pkg/modules/user"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/types/coretypes"
	"github.com/SigNoz/signoz/pkg/valuer"
)

type provider struct {
	config identn.GatewayConfig
	syncer *syncer // nil skips syncing users and roles
	logger *slog.Logger

	mu     sync.Mutex
	keys   map[string]ed25519.PublicKey // by key ID
	loaded time.Time
}

// reloadEvery limits how often a token with an unknown key ID rereads the keys.
const reloadEvery = 10 * time.Second

type claims struct {
	jwt.RegisteredClaims
	Org       string   `json:"org"`
	Email     string   `json:"email"`
	Principal string   `json:"principal"`
	Roles     []string `json:"roles"`
}

// grantsOnly is set when the authz tuples live in api-gateway's OpenFGA.
func NewFactory(orgGetter organization.Getter, userGetter user.Getter, userSetter user.Setter, authz authz.AuthZ, sas serviceaccount.Module, grantsOnly bool) factory.ProviderFactory[identn.IdentN, identn.Config] {
	return factory.NewProviderFactory(factory.MustNewName(authtypes.IdentNProviderGateway.StringValue()), func(ctx context.Context, providerSettings factory.ProviderSettings, config identn.Config) (identn.IdentN, error) {
		p, err := New(config.Gateway)
		if err != nil {
			return nil, err
		}

		p.logger = factory.NewScopedProviderSettings(providerSettings, "github.com/SigNoz/signoz/pkg/identn/gatewayidentn").Logger()
		p.syncer = &syncer{orgs: orgGetter, getter: userGetter, setter: userSetter, authz: authz, sas: sas, grantsOnly: grantsOnly, seen: map[string]synced{}}

		return p, nil
	})
}

// New loads the public keys in config.KeysDir.
func New(config identn.GatewayConfig) (*provider, error) {
	keys, err := loadKeys(config.KeysDir)
	if err != nil {
		return nil, err
	}

	return &provider{config: config, keys: keys, loaded: time.Now()}, nil
}

// loadKeys reads every *.pem public key in dir. A key's ID is the hex of the
// first 8 bytes of its SHA-256, as api-gateway computes it.
func loadKeys(dir string) (map[string]ed25519.PublicKey, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.pem"))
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
		return nil, errors.Newf(errors.TypeInvalidInput, errors.CodeInvalidInput, "no gateway keys in %q", dir)
	}

	return keys, nil
}

// key finds a key by ID. An unknown ID rereads the directory, so a key added
// to it, such as the next one in a rotation, works without a restart.
func (provider *provider) key(kid string) (ed25519.PublicKey, bool) {
	provider.mu.Lock()
	defer provider.mu.Unlock()

	if key, ok := provider.keys[kid]; ok || time.Since(provider.loaded) < reloadEvery {
		return key, ok
	}

	// A failed read keeps the keys already loaded.
	if keys, err := loadKeys(provider.config.KeysDir); err == nil {
		provider.keys = keys
	}

	provider.loaded = time.Now()
	key, ok := provider.keys[kid]

	return key, ok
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
		if key, ok := provider.key(kid); ok {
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

	// The synced user or service account is named after the email, and rows
	// without one can't be read back.
	email, err := valuer.NewEmail(c.Email)
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeUnauthenticated, errors.CodeUnauthenticated, "invalid gateway identity email")
	}

	// Checked here because syncing panics on an invalid role name.
	for _, role := range c.Roles {
		if _, err := coretypes.TypeRole.Selector(role); err != nil {
			return nil, errors.Wrapf(err, errors.TypeUnauthenticated, errors.CodeUnauthenticated, "invalid gateway identity role %q", role)
		}
	}

	var id *authtypes.Identity
	switch c.Principal {
	case "user":
		id = authtypes.NewPrincipalUserIdentity(sub, org, email, authtypes.IdentNProviderGateway)
	case "service_account":
		id = authtypes.NewPrincipalServiceAccountIdentity(sub, org, email, authtypes.IdentNProviderGateway)
	default:
		return nil, errors.Newf(errors.TypeUnauthenticated, errors.CodeUnauthenticated, "unknown gateway identity principal %q", c.Principal)
	}

	if provider.syncer != nil {
		if err := provider.syncer.sync(r.Context(), id, c.Roles); err != nil {
			// The identn middleware drops the error and serves the request
			// unauthenticated, so this is the only trace of it.
			provider.logger.ErrorContext(r.Context(), "cannot sync gateway identity", slog.String("principal", c.Principal), slog.String("org_id", c.Org), errors.Attr(err))

			return nil, err
		}
	}

	return id, nil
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
