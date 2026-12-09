package identn

import (
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/factory"
)

type Config struct {
	// Config for tokenizer identN resolver
	Tokenizer TokenizerConfig `mapstructure:"tokenizer"`

	// Config for apikey identN resolver
	APIKeyConfig APIKeyConfig `mapstructure:"apikey"`

	// Config for impersonation identN resolver
	Impersonation ImpersonationConfig `mapstructure:"impersonation"`

	// Config for the identN resolver that trusts api-gateway's signed identity
	Gateway GatewayConfig `mapstructure:"gateway"`
}

type GatewayConfig struct {
	// Toggles the identN resolver
	Enabled bool `mapstructure:"enabled"`

	// Header carrying the signed identity token
	Header string `mapstructure:"header"`

	// Directory of PEM Ed25519 public keys api-gateway signs with
	KeysDir string `mapstructure:"keys_dir"`

	// Expected token issuer
	Issuer string `mapstructure:"issuer"`
}

type ImpersonationConfig struct {
	// Toggles the identN resolver
	Enabled bool `mapstructure:"enabled"`
}

type TokenizerConfig struct {
	// Toggles the identN resolver
	Enabled bool `mapstructure:"enabled"`

	// Headers to extract from incoming requests
	Headers []string `mapstructure:"headers"`
}

type APIKeyConfig struct {
	// Toggles the identN resolver
	Enabled bool `mapstructure:"enabled"`

	// Headers to extract from incoming requests
	Headers []string `mapstructure:"headers"`
}

func NewConfigFactory() factory.ConfigFactory {
	return factory.NewConfigFactory(factory.MustNewName("identn"), newConfig)
}

func newConfig() factory.Config {
	return &Config{
		Tokenizer: TokenizerConfig{
			Enabled: true,
			Headers: []string{"Authorization"},
		},
		APIKeyConfig: APIKeyConfig{
			Enabled: true,
			Headers: []string{"SIGNOZ-API-KEY"},
		},
		Impersonation: ImpersonationConfig{
			Enabled: false,
		},
		Gateway: GatewayConfig{
			Enabled: false,
			Header:  "X-Signoz-Identity",
			Issuer:  "api-gateway",
		},
	}
}

func (c Config) Validate() error {
	if c.Gateway.Enabled {
		if c.Gateway.KeysDir == "" {
			return errors.New(errors.TypeInvalidInput, errors.CodeInvalidInput, "identn::gateway::keys_dir is required when identn::gateway is enabled")
		}

		// api-gateway checks tokens and API keys, so SigNoz's own must be off.
		if c.Tokenizer.Enabled || c.APIKeyConfig.Enabled {
			return errors.New(errors.TypeInvalidInput, errors.CodeInvalidInput, "identn::tokenizer and identn::apikey must be disabled when identn::gateway is enabled")
		}

		// Impersonation is resolved first and would make every request root.
		if c.Impersonation.Enabled {
			return errors.New(errors.TypeInvalidInput, errors.CodeInvalidInput, "identn::impersonation cannot be enabled if identn::gateway is enabled")
		}
	}

	if c.Impersonation.Enabled {
		if c.Tokenizer.Enabled {
			return errors.New(errors.TypeInvalidInput, errors.CodeInvalidInput, "identn::impersonation cannot be enabled if identn::tokenizer is enabled")
		}

		if c.APIKeyConfig.Enabled {
			return errors.New(errors.TypeInvalidInput, errors.CodeInvalidInput, "identn::impersonation cannot be enabled if identn::apikey is enabled")
		}
	}

	return nil
}
