package provider

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config stores file references, never private key or HMAC secret contents.
type Config struct {
	SubjectIDType  string               `yaml:"subject_id_type"`
	PSUTSecretFile string               `yaml:"psut_secret_file"`
	BREG           BREGConfig           `yaml:"breg"`
	TokenClient    TokenClientConfig    `yaml:"token_client"`
	ClaimMap       map[string]string    `yaml:"claim_map"`
	HTTP           HTTPConfig           `yaml:"http"`
	Demo           DemoConfig           `yaml:"demo"`
	Notifications  *NotificationsConfig `yaml:"notifications"`
}
type BREGConfig struct {
	BaseURL            string   `yaml:"base_url"`
	Route              string   `yaml:"route"`
	Selector           string   `yaml:"selector"`
	SelectorField      string   `yaml:"selector_field"`
	AccessProfile      string   `yaml:"access_profile"`
	ProvisionedFields  []string `yaml:"provisioned_fields"`
	AccountCheckFields []string `yaml:"account_check_fields"`
}
type TokenClientConfig struct {
	TokenEndpoint        string   `yaml:"token_endpoint"`
	AssertionAudience    string   `yaml:"assertion_audience"`
	ClientID             string   `yaml:"client_id"`
	PrivateKeyFile       string   `yaml:"private_key_file"`
	KeyID                string   `yaml:"key_id"`
	Resource             string   `yaml:"resource"`
	Scopes               []string `yaml:"scopes"`
	AssertionTTLSeconds  int      `yaml:"assertion_ttl_seconds"`
	TokenCacheMaxSeconds int      `yaml:"token_cache_max_seconds"`
}
type HTTPConfig struct {
	TimeoutSeconds    int    `yaml:"timeout_seconds"`
	MaxResponseBytes  int64  `yaml:"max_response_bytes"`
	AllowInsecureHTTP bool   `yaml:"allow_insecure_http"`
	CAFile            string `yaml:"ca_file"`
}
type DemoConfig struct {
	StaticOTPEnabled bool          `yaml:"static_otp_enabled"`
	StaticOTPFile    string        `yaml:"static_otp_file"`
	Mailpit          MailpitConfig `yaml:"mailpit"`
}
type MailpitConfig struct {
	Enabled     bool   `yaml:"enabled"`
	SMTPAddress string `yaml:"smtp_address"`
	Sender      string `yaml:"sender"`
	Recipient   string `yaml:"recipient"`
}

// NotificationsConfig selects Registry Notifications as the production OTP path. The
// presence of the block enables it. The token client identity and private key
// are the ones configured under token_client.
type NotificationsConfig struct {
	BaseURL               string                                `yaml:"base_url"`
	TokenResource         string                                `yaml:"token_resource"`
	TokenScopes           []string                              `yaml:"token_scopes"`
	CodeTTLSeconds        int                                   `yaml:"code_ttl_seconds"`
	ResendCooldownSeconds int                                   `yaml:"resend_cooldown_seconds"`
	MaxSendsPerHour       int                                   `yaml:"max_sends_per_hour"`
	MaxTrackedPeople      int                                   `yaml:"max_tracked_people"`
	MaxPendingCodes       int                                   `yaml:"max_pending_codes"`
	ContactFields         map[string]string                     `yaml:"contact_fields"`
	Channels              map[string]NotificationsChannelConfig `yaml:"channels"`
}

// NotificationsChannelConfig names the reviewed Notifications template for one channel.
type NotificationsChannelConfig struct {
	SenderProfile   string `yaml:"sender_profile"`
	TemplateID      string `yaml:"template_id"`
	TemplateVersion string `yaml:"template_version"`
	Locale          string `yaml:"locale"`
}

func LoadConfigFromEnv() (Config, error) {
	return LoadConfig(os.Getenv("REGISTRY_ESIGNET_CONFIG_FILE"))
}
func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := readBounded(path, 1<<20)
	if err != nil {
		return c, errors.New("configuration file unavailable")
	}
	var document yaml.Node
	if yaml.Unmarshal(b, &document) != nil {
		return Config{}, errors.New("configuration YAML invalid")
	}
	if hasTopLevelKey(&document, "mint") {
		return Config{}, errors.New("configuration invalid: mint is retired; use token_client")
	}
	if hasTopLevelKey(&document, "messaging") {
		return Config{}, errors.New("configuration invalid: messaging is retired; use notifications")
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if d.Decode(&c) != nil {
		return Config{}, errors.New("configuration YAML invalid")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return Config{}, errors.New("configuration must contain one YAML document")
	}
	c.defaults()
	if err = c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}
func (c *Config) defaults() {
	if c.SubjectIDType == "" {
		c.SubjectIDType = "uin"
	}
	if len(c.BREG.AccountCheckFields) == 0 {
		c.BREG.AccountCheckFields = []string{"uin", "status"}
	}
	if c.BREG.SelectorField == "" {
		c.BREG.SelectorField = "uin"
	}
	if c.TokenClient.AssertionTTLSeconds == 0 {
		c.TokenClient.AssertionTTLSeconds = 120
	}
	if c.TokenClient.TokenCacheMaxSeconds == 0 {
		c.TokenClient.TokenCacheMaxSeconds = 300
	}
	if c.HTTP.TimeoutSeconds == 0 {
		c.HTTP.TimeoutSeconds = 10
	}
	if c.HTTP.MaxResponseBytes == 0 {
		c.HTTP.MaxResponseBytes = 1 << 20
	}
	if m := c.Notifications; m != nil {
		if m.CodeTTLSeconds == 0 {
			m.CodeTTLSeconds = 300
		}
		if m.ResendCooldownSeconds == 0 {
			m.ResendCooldownSeconds = 60
		}
		if m.MaxSendsPerHour == 0 {
			m.MaxSendsPerHour = 5
		}
		if m.MaxTrackedPeople == 0 {
			m.MaxTrackedPeople = defaultMaxTrackedPeople
		}
		if m.MaxPendingCodes == 0 {
			m.MaxPendingCodes = defaultMaxPendingCodes
		}
	}
}
func (c Config) validate() error {
	invalid := []string{}
	check := func(ok bool, field string) {
		if !ok {
			invalid = append(invalid, field)
		}
	}
	check(validText(c.SubjectIDType), "subject_id_type")
	check(!blank(c.PSUTSecretFile), "psut_secret_file")
	check(validText(c.TokenClient.ClientID), "token_client.client_id")
	check(!blank(c.TokenClient.PrivateKeyFile), "token_client.private_key_file")
	check(validText(c.TokenClient.KeyID), "token_client.key_id")
	check(validText(c.BREG.Route) && !strings.ContainsAny(c.BREG.Route, "/\\?#") && c.BREG.Route != "." && c.BREG.Route != "..", "breg.route")
	check(validText(c.BREG.Selector), "breg.selector")
	check(validField(c.BREG.SelectorField), "breg.selector_field")
	check(validEndpoint(c.TokenClient.TokenEndpoint, c.HTTP.AllowInsecureHTTP), "token_client.token_endpoint")
	check(validEndpoint(c.TokenClient.AssertionAudience, c.HTTP.AllowInsecureHTTP), "token_client.assertion_audience")
	check(validResource(c.TokenClient.Resource), "token_client.resource")
	check(validEndpoint(c.BREG.BaseURL, c.HTTP.AllowInsecureHTTP), "breg.base_url")
	check(c.TokenClient.AssertionTTLSeconds >= 1 && c.TokenClient.AssertionTTLSeconds <= 300, "token_client.assertion_ttl_seconds")
	check(c.TokenClient.TokenCacheMaxSeconds >= 1 && c.TokenClient.TokenCacheMaxSeconds <= 86400, "token_client.token_cache_max_seconds")
	check(validScopes(c.TokenClient.Scopes), "token_client.scopes")
	check(c.HTTP.TimeoutSeconds >= 1 && c.HTTP.TimeoutSeconds <= 120, "http.timeout_seconds")
	check(c.HTTP.MaxResponseBytes >= 1 && c.HTTP.MaxResponseBytes <= 16<<20, "http.max_response_bytes")
	check(!c.Demo.StaticOTPEnabled || !blank(c.Demo.StaticOTPFile), "demo.static_otp_file")
	check(!c.Demo.StaticOTPEnabled || !c.Demo.Mailpit.Enabled, "demo.challenge_mode")
	if c.Demo.Mailpit.Enabled {
		check(validMailpitAddress(c.Demo.Mailpit.SMTPAddress), "demo.mailpit.smtp_address")
		check(validMailAddress(c.Demo.Mailpit.Sender), "demo.mailpit.sender")
		check(validMailAddress(c.Demo.Mailpit.Recipient), "demo.mailpit.recipient")
	}
	if m := c.Notifications; m != nil {
		check(!c.Demo.StaticOTPEnabled && !c.Demo.Mailpit.Enabled, "demo.challenge_mode")
		m.validate(check, c.BREG.ProvisionedFields, c.HTTP.AllowInsecureHTTP)
		// The cooldown starts when a request is admitted. The BREG lookup then takes
		// up to one HTTP timeout and the send up to two (token, then message), so the
		// cooldown must be at least three timeouts for two sends for one person and
		// binding never to overlap.
		check(m.ResendCooldownSeconds >= 3*c.HTTP.TimeoutSeconds, "notifications.resend_cooldown_seconds (at least three times http.timeout_seconds)")
	}
	check(len(c.BREG.ProvisionedFields) > 0, "breg.provisioned_fields")
	for _, s := range c.BREG.ProvisionedFields {
		if !validField(s) {
			check(false, "breg.provisioned_fields")
			break
		}
	}
	check(len(c.BREG.AccountCheckFields) > 0, "breg.account_check_fields")
	for _, s := range c.BREG.AccountCheckFields {
		if !validField(s) || !contains(c.BREG.ProvisionedFields, s) {
			check(false, "breg.account_check_fields")
			break
		}
	}
	check(contains(c.BREG.AccountCheckFields, c.BREG.SelectorField), "breg.account_check_fields")
	for k, v := range c.ClaimMap {
		if blank(k) || (!validField(v) && v != "$psut") || k == "sub" && v != "$psut" || reservedClaim(k) {
			check(false, "claim_map")
			break
		}
	}
	if len(invalid) > 0 {
		return errors.New("configuration invalid: " + strings.Join(invalid, ", "))
	}
	return nil
}

func (m *NotificationsConfig) validate(check func(bool, string), provisioned []string, insecure bool) {
	check(validEndpoint(m.BaseURL, insecure), "notifications.base_url")
	check(validResource(m.TokenResource), "notifications.token_resource")
	check(validScopes(m.TokenScopes), "notifications.token_scopes")
	check(m.CodeTTLSeconds >= 60 && m.CodeTTLSeconds <= 900, "notifications.code_ttl_seconds")
	check(m.ResendCooldownSeconds >= 1 && m.ResendCooldownSeconds <= 3600, "notifications.resend_cooldown_seconds")
	check(m.MaxSendsPerHour >= 1 && m.MaxSendsPerHour <= 60, "notifications.max_sends_per_hour")
	check(m.MaxTrackedPeople >= 1 && m.MaxTrackedPeople <= 1_000_000, "notifications.max_tracked_people")
	check(m.MaxPendingCodes >= 1 && m.MaxPendingCodes <= 1_000_000, "notifications.max_pending_codes")
	channels := true
	for name, ch := range m.Channels {
		if name != "email" && name != "phone" {
			channels = false
			continue
		}
		check(validNotificationsToken(ch.SenderProfile) && validNotificationsToken(ch.TemplateID) && validTemplateVersion(ch.TemplateVersion) && validNotificationsToken(ch.Locale), "notifications.channels."+name)
	}
	check(channels && len(m.Channels) > 0, "notifications.channels")
	contacts := len(m.ContactFields) == len(m.Channels)
	for name, field := range m.ContactFields {
		_, configured := m.Channels[name]
		if !configured || !validField(field) || !contains(provisioned, field) {
			contacts = false
		}
	}
	check(contacts, "notifications.contact_fields")
}

// validTemplateVersion applies the Notifications rule for a template
// version: 1 to 32 lowercase letters, digits, dots or hyphens, starting with a
// letter or digit, with no empty dot-separated run.
func validTemplateVersion(s string) bool {
	if s == "" || len(s) > 32 || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for _, b := range []byte(s) {
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '-') {
			return false
		}
	}
	return !strings.Contains(s, "..") && !strings.HasSuffix(s, ".")
}

// validNotificationsToken accepts the visible ASCII identifiers Registry Notifications uses.
func validNotificationsToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, b := range []byte(s) {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func hasTopLevelKey(document *yaml.Node, name string) bool {
	if document == nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return false
	}
	mapping := document.Content[0]
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == name {
			return true
		}
	}
	return false
}

func validScopes(scopes []string) bool {
	if len(scopes) == 0 || len(scopes) > 32 {
		return false
	}
	seen := make(map[string]struct{}, len(scopes))
	for _, scope := range scopes {
		if len(scope) > 256 || !validScopeToken(scope) {
			return false
		}
		if _, ok := seen[scope]; ok {
			return false
		}
		seen[scope] = struct{}{}
	}
	return len(strings.Join(scopes, " ")) <= 4<<10
}

func validScopeToken(scope string) bool {
	if scope == "" {
		return false
	}
	for _, b := range []byte(scope) {
		if b != 0x21 && (b < 0x23 || b > 0x5b) && (b < 0x5d || b > 0x7e) {
			return false
		}
	}
	return true
}

func parseScope(scope string) ([]string, bool) {
	if scope == "" || len(scope) > 4<<10 {
		return nil, false
	}
	values := strings.Split(scope, " ")
	for _, value := range values {
		if !validScopeToken(value) {
			return nil, false
		}
	}
	return values, true
}

func validResource(resource string) bool {
	u, err := url.Parse(resource)
	return err == nil && len(resource) <= 4096 && u.IsAbs() && u.Scheme != "" && !strings.Contains(resource, "#") && u.User == nil
}
func reservedClaim(s string) bool {
	switch s {
	case "iss", "aud", "exp", "iat", "nbf", "jti", "nonce", "auth_time", "acr", "amr", "azp", "at_hash", "c_hash", "sid", "cnf", "verified_claims":
		return true
	}
	return false
}

func validEndpoint(s string, insecure bool) bool {
	u, e := url.Parse(s)
	return e == nil && u.Host != "" && u.User == nil && u.Fragment == "" && u.RawQuery == "" && (u.Scheme == "https" || insecure && u.Scheme == "http")
}
func validField(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}
func blank(s string) bool { return strings.TrimSpace(s) == "" }
func readBounded(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.New("file unavailable")
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errors.New("file invalid")
	}
	return b, nil
}
