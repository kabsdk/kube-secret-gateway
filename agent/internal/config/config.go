// Package config loads and validates the agent YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	DefaultPath                 = "/etc/kube-secret-gateway-agent/config.yaml"
	DefaultStateDir             = "/var/lib/kube-secret-gateway-agent"
	DefaultMetricsListenAddress = "0.0.0.0:9091"

	DefaultTimeout = 30 * time.Second
	MinTimeout     = time.Second
	MaxTimeout     = 10 * time.Minute

	DefaultInterval = 5 * time.Minute
	MinInterval     = 10 * time.Second
	MaxInterval     = 7 * 24 * time.Hour

	DefaultFileMode fs.FileMode = 0o600
)

// Error lists every problem found while validating a configuration.
type Error struct {
	Problems []string
}

func (e *Error) Error() string {
	return "invalid configuration: " + strings.Join(e.Problems, "; ")
}

// Config is a validated configuration.
type Config struct {
	Gateway   Gateway
	Metrics   Metrics
	Exposures []Exposure
}

// Gateway is where and how to reach kube-secret-gateway.
type Gateway struct {
	// URL is the base URL, with any trailing slash removed. Exposure requests
	// are made to URL + "/exposures/" + name.
	URL     *url.URL
	CAFile  string
	Timeout time.Duration
	// AllowHTTP permits a plain http:// URL, which is refused by default.
	AllowHTTP bool
}

// Metrics configures the Prometheus listener used in continuous mode.
type Metrics struct {
	ListenAddress string
}

// Auth locates one exposure's HTTP Basic Auth credentials.
type Auth struct {
	Username     string
	PasswordFile string
}

// Resolve reads the password immediately before a request so rotation takes
// effect without restarting the agent.
func (a Auth) Resolve(exposureName string) (username, password string, err error) {
	data, err := os.ReadFile(a.PasswordFile)
	if err != nil {
		return "", "", fmt.Errorf("exposure %q: passwordFile: %w", exposureName, err)
	}
	password = string(data)
	if password == "" {
		return "", "", fmt.Errorf("exposure %q: passwordFile %s is empty", exposureName, a.PasswordFile)
	}
	return a.Username, password, nil
}

// Exposure is one server exposure and its local synchronization lifecycle.
type Exposure struct {
	Name            string
	Auth            Auth
	Interval        time.Duration
	OnChangeCommand []string
	Targets         []Target
}

// Target is one local file and what to write into it. Exactly one of Key,
// Keys and Env is set.
type Target struct {
	// Key installs one value exactly as served.
	Key string
	// Keys installs several values concatenated in order, such as a
	// certificate followed by its private key for HAProxy.
	Keys []string
	// Env installs NAME='value' lines, sorted by name.
	Env []EnvVar

	Path string
	Mode fs.FileMode
	// UID and GID own the installed file. -1 leaves that part of the
	// ownership to the agent's own user and group.
	UID, GID int
}

// EnvVar is one line of an env target: the variable Name set to the value of
// exposure key Key.
type EnvVar struct {
	Name string
	Key  string
}

// SourceKeys lists the exposure keys the target reads, in order.
func (t Target) SourceKeys() []string {
	switch {
	case t.Env != nil:
		keys := make([]string, len(t.Env))
		for i, v := range t.Env {
			keys[i] = v.Key
		}
		return keys
	case t.Keys != nil:
		return t.Keys
	default:
		return []string{t.Key}
	}
}

// OwnershipSet reports whether the target sets an owner or a group.
func (t Target) OwnershipSet() bool { return t.UID >= 0 || t.GID >= 0 }

// Load reads and validates the configuration file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading configuration: %w", err)
	}
	return Parse(data)
}

// Parse validates one YAML document. Unknown fields are errors.
func Parse(data []byte) (*Config, error) {
	var doc document
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, &Error{Problems: []string{"configuration is empty"}}
		}
		return nil, fmt.Errorf("invalid configuration: malformed YAML: %w", err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, fmt.Errorf("invalid configuration: malformed YAML: %w", err)
	default:
		return nil, &Error{Problems: []string{"configuration must be a single YAML document"}}
	}
	return doc.resolve()
}

type document struct {
	Gateway   gatewayDoc    `yaml:"gateway"`
	Metrics   metricsDoc    `yaml:"metrics"`
	Exposures []exposureDoc `yaml:"exposures"`
}

type gatewayDoc struct {
	URL       string `yaml:"url"`
	CAFile    string `yaml:"caFile"`
	Timeout   string `yaml:"timeout"`
	AllowHTTP bool   `yaml:"allowHTTP"`
}

type metricsDoc struct {
	ListenAddress *string `yaml:"listenAddress"`
}

type exposureDoc struct {
	Name            string      `yaml:"name"`
	Auth            *authDoc    `yaml:"auth"`
	Interval        string      `yaml:"interval"`
	Targets         []targetDoc `yaml:"targets"`
	OnChangeCommand []string    `yaml:"onChangeCommand"`
}

type authDoc struct {
	Username     string `yaml:"username"`
	PasswordFile string `yaml:"passwordFile"`
}

type targetDoc struct {
	Key   string            `yaml:"key"`
	Keys  []string          `yaml:"keys"`
	Env   map[string]string `yaml:"env"`
	Path  string            `yaml:"path"`
	Mode  string            `yaml:"mode"`
	Owner string            `yaml:"owner"`
	Group string            `yaml:"group"`
}

const dns1123LabelPattern = `[a-z0-9]([-a-z0-9]*[a-z0-9])?`

var (
	nameRE = regexp.MustCompile(`^` + dns1123LabelPattern + `(\.` + dns1123LabelPattern + `)*$`)
	keyRE  = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)
	envRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func (d *document) resolve() (*Config, error) {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	cfg := &Config{Metrics: Metrics{ListenAddress: DefaultMetricsListenAddress}}

	switch {
	case d.Gateway.URL == "":
		add("gateway.url is required")
	default:
		u, err := url.Parse(d.Gateway.URL)
		switch {
		case err != nil:
			add("gateway.url %q: %v", d.Gateway.URL, err)
		case u.Scheme != "http" && u.Scheme != "https":
			add("gateway.url %q: scheme must be http or https", d.Gateway.URL)
		case u.Host == "":
			add("gateway.url %q: no host", d.Gateway.URL)
		case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
			add("gateway.url %q: must not carry credentials, a query or a fragment", d.Gateway.URL)
		case u.Scheme == "http" && !d.Gateway.AllowHTTP:
			add("gateway.url %q: plain HTTP sends the password and the Secret values unencrypted; "+
				"use https, or set gateway.allowHTTP: true if the network is already encrypted", d.Gateway.URL)
		default:
			u.Path = strings.TrimSuffix(u.Path, "/")
			cfg.Gateway.URL = u
		}
	}
	cfg.Gateway.AllowHTTP = d.Gateway.AllowHTTP
	cfg.Gateway.CAFile = d.Gateway.CAFile
	cfg.Gateway.Timeout = DefaultTimeout
	if d.Gateway.Timeout != "" {
		switch timeout, err := time.ParseDuration(d.Gateway.Timeout); {
		case err != nil:
			add("gateway.timeout %q: %v", d.Gateway.Timeout, err)
		case timeout < MinTimeout || timeout > MaxTimeout:
			add("gateway.timeout %s is outside %s..%s", timeout, MinTimeout, MaxTimeout)
		default:
			cfg.Gateway.Timeout = timeout
		}
	}

	if d.Metrics.ListenAddress != nil {
		cfg.Metrics.ListenAddress = *d.Metrics.ListenAddress
	}
	if err := validateListenAddress(cfg.Metrics.ListenAddress); err != nil {
		add("metrics.listenAddress: %v", err)
	}

	if len(d.Exposures) == 0 {
		add("exposures must list at least one exposure")
	}
	seenName := make(map[string]int, len(d.Exposures))
	seenPath := make(map[string]string)
	for i, raw := range d.Exposures {
		where := fmt.Sprintf("exposures[%d]", i)
		e := Exposure{Name: raw.Name, Interval: DefaultInterval}
		switch {
		case raw.Name == "":
			add("%s: name is required", where)
		case !nameRE.MatchString(raw.Name) || len(raw.Name) > 253:
			add("%s: name %q is not a valid exposure name", where, raw.Name)
		default:
			if j, dup := seenName[raw.Name]; dup {
				add("%s: duplicate exposure name %q (already used by exposures[%d])", where, raw.Name, j)
			} else {
				seenName[raw.Name] = i
			}
		}

		if raw.Auth == nil {
			add("%s.auth: required", where)
		} else {
			e.Auth = Auth{Username: raw.Auth.Username, PasswordFile: raw.Auth.PasswordFile}
			if raw.Auth.Username == "" {
				add("%s.auth.username: required", where)
			}
			switch {
			case raw.Auth.PasswordFile == "":
				add("%s.auth.passwordFile: required", where)
			case !filepath.IsAbs(raw.Auth.PasswordFile):
				add("%s.auth.passwordFile: %q must be an absolute path", where, raw.Auth.PasswordFile)
			}
		}

		if raw.Interval != "" {
			switch interval, err := time.ParseDuration(raw.Interval); {
			case err != nil:
				add("%s.interval %q: %v", where, raw.Interval, err)
			case interval < MinInterval || interval > MaxInterval:
				add("%s.interval %s is outside %s..%s", where, interval, MinInterval, MaxInterval)
			default:
				e.Interval = interval
			}
		}
		if raw.OnChangeCommand != nil {
			if len(raw.OnChangeCommand) == 0 || raw.OnChangeCommand[0] == "" {
				add("%s.onChangeCommand must start with a command to run", where)
			} else {
				e.OnChangeCommand = append([]string(nil), raw.OnChangeCommand...)
			}
		}

		if len(raw.Targets) == 0 {
			add("%s.targets: at least one target is required", where)
		}
		for j, target := range raw.Targets {
			targetWhere := fmt.Sprintf("%s.targets[%d]", where, j)
			t := Target{Mode: DefaultFileMode, UID: -1, GID: -1}
			resolveContent(&t, target, targetWhere, add)
			switch {
			case target.Path == "":
				add("%s.path: required", targetWhere)
			case !filepath.IsAbs(target.Path):
				add("%s.path: %q must be absolute", targetWhere, target.Path)
			case strings.HasSuffix(target.Path, string(filepath.Separator)):
				add("%s.path: %q must name a file, not a directory", targetWhere, target.Path)
			default:
				cleanPath := filepath.Clean(target.Path)
				t.Path = cleanPath
				if owner, dup := seenPath[cleanPath]; dup {
					add("%s.path: %q normalizes to %q, already installed by %s", targetWhere, target.Path, cleanPath, owner)
				} else {
					seenPath[cleanPath] = targetWhere
				}
			}
			if target.Mode != "" {
				switch mode, err := strconv.ParseUint(target.Mode, 8, 32); {
				case err != nil || !strings.HasPrefix(target.Mode, "0"):
					add("%s.mode: %q must be octal and start with 0, such as \"0640\"", targetWhere, target.Mode)
				case mode&^0o777 != 0:
					add("%s.mode: %q must not set bits outside 0777", targetWhere, target.Mode)
				default:
					t.Mode = fs.FileMode(mode)
				}
			}
			if id, err := resolveID(target.Owner, lookupUID, "/etc/passwd"); err != nil {
				add("%s.owner: %v", targetWhere, err)
			} else {
				t.UID = id
			}
			if id, err := resolveID(target.Group, lookupGID, "/etc/group"); err != nil {
				add("%s.group: %v", targetWhere, err)
			} else {
				t.GID = id
			}
			e.Targets = append(e.Targets, t)
		}
		cfg.Exposures = append(cfg.Exposures, e)
	}

	if len(problems) > 0 {
		return nil, &Error{Problems: problems}
	}
	return cfg, nil
}

// resolveContent sets what a target writes: exactly one of key, keys and env.
func resolveContent(t *Target, doc targetDoc, where string, add func(string, ...any)) {
	set := 0
	for _, isSet := range []bool{doc.Key != "", doc.Keys != nil, doc.Env != nil} {
		if isSet {
			set++
		}
	}
	validKey := func(field, key string) bool {
		if !keyRE.MatchString(key) {
			add("%s.%s: %q is not a valid Secret key", where, field, key)
			return false
		}
		return true
	}
	switch {
	case set == 0:
		add("%s.key: required (or set keys or env instead)", where)
	case set > 1:
		add("%s: set only one of key, keys and env", where)
	case doc.Key != "":
		if validKey("key", doc.Key) {
			t.Key = doc.Key
		}
	case doc.Keys != nil:
		if len(doc.Keys) == 0 {
			add("%s.keys: list at least one key", where)
		}
		for i, key := range doc.Keys {
			field := fmt.Sprintf("keys[%d]", i)
			switch {
			case !validKey(field, key):
			case slices.Index(doc.Keys, key) != i:
				add("%s.%s: duplicate key %q", where, field, key)
			}
		}
		t.Keys = slices.Clone(doc.Keys)
	default:
		if len(doc.Env) == 0 {
			add("%s.env: map at least one variable to a key", where)
		}
		for _, name := range slices.Sorted(maps.Keys(doc.Env)) {
			key := doc.Env[name]
			if !envRE.MatchString(name) {
				add("%s.env: %q is not a valid environment variable name", where, name)
			}
			validKey("env."+name, key)
			t.Env = append(t.Env, EnvVar{Name: name, Key: key})
		}
	}
}

// resolveID turns an owner or group into a numeric ID: -1 if spec is empty,
// the number itself if it is numeric, and otherwise the ID that lookup finds
// for the name.
func resolveID(spec string, lookup func(string) (string, error), file string) (int, error) {
	if spec == "" {
		return -1, nil
	}
	if id, err := strconv.ParseUint(spec, 10, 64); err == nil {
		if id > math.MaxInt32 {
			return 0, fmt.Errorf("numeric ID %s is larger than %d", spec, math.MaxInt32)
		}
		return int(id), nil
	}
	found, err := lookup(spec)
	if err != nil {
		// Static builds read only /etc/passwd and /etc/group, so names that
		// come from LDAP or another directory service are not found.
		return 0, fmt.Errorf("%q is not in %s; use the numeric ID instead", spec, file)
	}
	id, err := strconv.ParseUint(found, 10, 31)
	if err != nil {
		return 0, fmt.Errorf("%q has non-numeric ID %q", spec, found)
	}
	return int(id), nil
}

func lookupUID(name string) (string, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return "", err
	}
	return u.Uid, nil
}

func lookupGID(name string) (string, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return "", err
	}
	return g.Gid, nil
}

func validateListenAddress(addr string) error {
	if addr == "" {
		return errors.New("must not be empty")
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: expected host:port such as \"0.0.0.0:9091\"", addr)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("invalid port %q in %q", port, addr)
	}
	return nil
}
