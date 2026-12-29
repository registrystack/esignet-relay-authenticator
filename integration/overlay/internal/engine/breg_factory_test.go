package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mosip/esignet/internal/config"
)

// A missing BREG configuration must fail during provider construction, rather
// than silently selecting another identity backend.
func (ts *IdsystemFactoryTestSuite) TestBREGRequiresConfiguration() {
	ts.T().Setenv("REGISTRY_ESIGNET_CONFIG_FILE", "")
	authn, audit, err := NewIDSystemProviders(&config.AppConfig{Provider: "breg"}, nil, nil, nil)
	ts.Require().Error(err)
	ts.Equal("configuration file unavailable", err.Error())
	ts.Nil(authn)
	ts.Nil(audit)
}

// Exercise host selection, the mounted configuration and the real verifier.
// Construction must not contact an issuer, registry or delivery service.
func (ts *IdsystemFactoryTestSuite) TestBREGNotificationsConfiguration() {
	dir := ts.T().TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ts.Require().NoError(err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	ts.Require().NoError(err)
	keyPath := filepath.Join(dir, "key.pem")
	secretPath := filepath.Join(dir, "psut")
	ts.Require().NoError(os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600))
	ts.Require().NoError(os.WriteFile(secretPath, []byte(strings.Repeat("s", 32)), 0600))
	path := filepath.Join(dir, "provider.yaml")
	ts.T().Setenv("REGISTRY_ESIGNET_CONFIG_FILE", path)
	doc := fmt.Sprintf(`
psut_secret_file: %s
breg:
  base_url: https://population.example.test
  route: population
  selector: by-uin
  provisioned_fields: [uin, status, email-address]
token_client:
  token_endpoint: https://issuer.example.test/token
  assertion_audience: https://issuer.example.test/token
  client_id: esignet-source
  private_key_file: %s
  key_id: test-key
  resource: urn:breg:population
  scopes: [registry.read, records.lookup]
notifications:
  base_url: https://notifications.example.test
  token_resource: urn:notifications:test
  token_scopes: [notifications:send]
  contact_fields: {email: email-address}
  channels:
    email: {sender_profile: otp-email, template_id: sign-in-code-email, template_version: "1", locale: en}
`, secretPath, keyPath)
	ts.Require().NoError(os.WriteFile(path, []byte(doc), 0600))
	cfg := &config.AppConfig{Provider: "breg"}
	authn, audit, err := NewIDSystemProviders(cfg, nil, nil, nil)
	ts.Require().NoError(err)
	ts.NotNil(authn)
	ts.NotNil(audit)

	retired := strings.Replace(doc, "notifications:", "messaging:", 1)
	ts.Require().NoError(os.WriteFile(path, []byte(retired), 0600))
	authn, audit, err = NewIDSystemProviders(cfg, nil, nil, nil)
	ts.Require().ErrorContains(err, "use notifications")
	ts.Nil(authn)
	ts.Nil(audit)
}
