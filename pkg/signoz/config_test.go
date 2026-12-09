package signoz

import (
	"context"
	"log/slog"
	"testing"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/config/configtest"
	"github.com/SigNoz/signoz/pkg/identn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This is a test to ensure that all fields of config implement the factory.Config interface and are valid with
// their default values.
func TestValidateConfig(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	_, err := NewConfig(context.Background(), logger, configtest.NewResolverConfig())
	assert.NoError(t, err)
}

func TestValidateConfig_OpenFGAGatewayNeedsIdentNGateway(t *testing.T) {
	config, err := NewConfig(context.Background(), slog.New(slog.DiscardHandler), configtest.NewResolverConfig())
	require.NoError(t, err)

	config.Authz.OpenFGA.Gateway = authz.OpenFGAGatewayConfig{Address: "auth:8091", Store: "t1", TokenFile: "/token"}
	assert.Error(t, validateConfig(config))

	config.IdentN.Gateway = identn.GatewayConfig{Enabled: true, KeysDir: "/keys"}
	config.IdentN.Tokenizer.Enabled, config.IdentN.APIKeyConfig.Enabled = false, false
	assert.NoError(t, validateConfig(config))
}
