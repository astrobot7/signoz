package identn

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConfigValidate(t *testing.T) {
	gateway := GatewayConfig{Enabled: true, KeysDir: "/keys"}

	for _, tt := range []struct {
		name  string
		c     Config
		valid bool
	}{
		{"Defaults_Valid", *newConfig().(*Config), true},
		{"GatewayAlone_Valid", Config{Gateway: gateway}, true},
		{"GatewayWithoutKeys_Invalid", Config{Gateway: GatewayConfig{Enabled: true}}, false},
		{"GatewayWithTokenizer_Invalid", Config{Gateway: gateway, Tokenizer: TokenizerConfig{Enabled: true}}, false},
		{"GatewayWithAPIKey_Invalid", Config{Gateway: gateway, APIKeyConfig: APIKeyConfig{Enabled: true}}, false},
		{"GatewayWithImpersonation_Invalid", Config{Gateway: gateway, Impersonation: ImpersonationConfig{Enabled: true}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.valid, tt.c.Validate() == nil)
		})
	}
}
