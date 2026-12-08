package authz

import (
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/factory"
)

type Config struct {
	// Provider is the name of the authorization provider to use.
	Provider string `mapstructure:"provider"`

	// OpenFGA is the configuration specific to the OpenFGA authorization provider.
	OpenFGA OpenFGAConfig `mapstructure:"openfga"`
}

type OpenFGAConfig struct {
	// MaxTuplesPerWrite is the maximum number of tuples to include in a single write call.
	MaxTuplesPerWrite int `mapstructure:"max_tuples_per_write"`

	// Gateway keeps the tuples in api-gateway's OpenFGA instead of the embedded one.
	Gateway OpenFGAGatewayConfig `mapstructure:"gateway"`
}

type OpenFGAGatewayConfig struct {
	// Address is api-gateway's OpenFGA gRPC address. Empty runs OpenFGA embedded, the default.
	Address string `mapstructure:"address"`

	// Store is this deployment's store; api-gateway only allows the deployment's name.
	Store string `mapstructure:"store"`

	// TokenFile holds the projected service account token, for the api-gateway audience, sent with every call.
	TokenFile string `mapstructure:"token_file"`

	// CAFile verifies api-gateway's certificate. Empty connects without TLS.
	CAFile string `mapstructure:"ca_file"`
}

func NewConfigFactory() factory.ConfigFactory {
	return factory.NewConfigFactory(factory.MustNewName("authz"), newConfig)
}

func newConfig() factory.Config {
	return &Config{
		Provider: "openfga",
		OpenFGA: OpenFGAConfig{
			MaxTuplesPerWrite: 300,
			Gateway: OpenFGAGatewayConfig{
				TokenFile: "/var/run/secrets/api-gateway/token",
			},
		},
	}
}

func (c Config) Validate() error {
	if gateway := c.OpenFGA.Gateway; gateway.Address != "" && (gateway.Store == "" || gateway.TokenFile == "") {
		return errors.New(errors.TypeInvalidInput, errors.CodeInvalidInput, "authz::openfga::gateway::store and token_file are required with authz::openfga::gateway::address")
	}

	return nil
}
