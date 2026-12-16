package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	defaultUpstreamSock             = "/var/run/docker.sock"
	defaultListenSock               = "/run/grimsel-docker-proxy/docker.sock"
	defaultListenSockMode           = os.FileMode(0o666)
	defaultTargetImages             = "grimsel-box-openhands:local"
	defaultTargetLabelKey           = "sandbox_spec_id"
	defaultTargetContainerPrefix    = "oh-agent-server-"
	defaultAllowedVolumePrefix      = "openhands-workspace-"
	defaultAllowedPullImagePrefixes = "ghcr.io/openhands/,docker.all-hands.dev/all-hands-ai/"
	defaultInjectSecurityOpt        = "seccomp=unconfined,apparmor=unconfined"
	defaultInjectStateTmpfs         = "/tmp/grimsel-box-state:rw,mode=1777,exec;/tmp/grimsel-agent-home:rw,mode=1777"
	defaultGrimselGroupID           = "openhands"
	defaultGrimselTokenTTLSecs      = 3600
	maxCreateBodyBytes              = 16 << 20 // 16 MiB
	maxVolumeCreateBodyBytes        = 1 << 20  // 1 MiB
	maxCreateRespCaptureBytes       = 64 << 10 // 64 KiB
	maxJSONDepth                    = 64
	imageCacheTTL                   = 10 * time.Second
	grimselHTTPTimeout              = 5 * time.Second
)

var apiVersionPrefixRE = regexp.MustCompile(`^/v[0-9]+(?:\.[0-9]+)?(/.*)?$`)

// dangerousCaps lists Linux capabilities that must never be granted to sandbox containers.
var dangerousCaps = map[string]struct{}{
	"ALL":                {},
	"SYS_ADMIN":          {},
	"NET_ADMIN":          {},
	"SYS_PTRACE":         {},
	"SYS_MODULE":         {},
	"SYS_RAWIO":          {},
	"SYS_BOOT":           {},
	"SYS_CHROOT":         {},
	"DAC_OVERRIDE":       {},
	"DAC_READ_SEARCH":    {},
	"FOWNER":             {},
	"SETUID":             {},
	"SETGID":             {},
	"MKNOD":              {},
	"AUDIT_CONTROL":      {},
	"MAC_ADMIN":          {},
	"MAC_OVERRIDE":       {},
	"NET_RAW":            {},
	"BPF":                {},
	"PERFMON":            {},
	"CHECKPOINT_RESTORE": {},
}

// forbiddenSourceExactDirs are host root/parent directories that must never be bind-mounted
// directly as a mount source (while allowing narrower non-sensitive subpaths such as /var/tmp/...).
var forbiddenSourceExactDirs = map[string]struct{}{
	"/":        {},
	"/var":     {},
	"/var/run": {},
	"/run":     {},
	"/var/lib": {},
}

// forbiddenSourcePrefixes are sensitive host directories that must never be bind-mounted
// either directly or via any subpath.
var forbiddenSourcePrefixes = []string{
	"/etc",
	"/proc",
	"/sys",
	"/root",
	"/dev",
	"/boot",
	"/var/lib/docker",
	"/etc/docker",
	"/var/run/docker",
	"/run/docker",
	"/usr",
	"/lib",
	"/lib64",
	"/sbin",
	"/bin",
}

// TmpfsSpec represents a tmpfs mount path and mount option string injected into matched containers.
type TmpfsSpec struct {
	Path    string
	Options string
}

// Config holds runtime configuration for the Docker Unix socket mutating proxy.
type Config struct {
	UpstreamSock                string
	ListenSock                  string
	ListenSockMode              os.FileMode
	ListenSockGID               int // -1 means do not chown group
	TargetImages                []string
	TargetLabelKey              string
	TargetContainerPrefix       string
	AllowedVolumePrefix         string
	AllowedPullImagePrefixes    []string
	InjectSecurityOpt           []string
	InjectUnconfinedSystempaths bool
	InjectStateTmpfs            []TmpfsSpec
	ScopedContainerAccess       bool
	SelfContainerName           string
	AllowKVMDevice              bool
	AllowHostNetwork            bool

	// Optional persistent JSON ledger file for minted Grimsel tokens across proxy restarts.
	StateFile string

	// Optional automatic per-sandbox Grimsel token minting & revocation.
	GrimselAdminURL     string
	GrimselAdminToken   string
	GrimselAgentURL     string
	GrimselGroupID      string
	GrimselTokenTTLSecs int
	GrimselTokenAmbient bool
}

func (c Config) grimselMintingEnabled() bool {
	return strings.TrimSpace(c.GrimselAdminURL) != "" && strings.TrimSpace(c.GrimselAdminToken) != ""
}

// LoadConfigFromEnv parses proxy configuration from environment variables with secure defaults.
func LoadConfigFromEnv(logger *log.Logger) (Config, error) {
	cfg := Config{
		UpstreamSock:                envOrDefault("UPSTREAM_DOCKER_SOCK", defaultUpstreamSock),
		ListenSock:                  envOrDefault("LISTEN_DOCKER_SOCK", defaultListenSock),
		ListenSockMode:              defaultListenSockMode,
		ListenSockGID:               -1,
		TargetImages:                splitCSV(envOrDefault("TARGET_IMAGES", defaultTargetImages)),
		TargetLabelKey:              strings.TrimSpace(envOrDefault("TARGET_LABEL_KEY", defaultTargetLabelKey)),
		TargetContainerPrefix:       strings.TrimSpace(envOrDefault("TARGET_CONTAINER_PREFIX", defaultTargetContainerPrefix)),
		AllowedVolumePrefix:         strings.TrimSpace(envOrDefault("ALLOWED_VOLUME_PREFIX", defaultAllowedVolumePrefix)),
		AllowedPullImagePrefixes:    splitCSV(envOrDefault("ALLOWED_PULL_IMAGE_PREFIXES", defaultAllowedPullImagePrefixes)),
		InjectUnconfinedSystempaths: envBoolOrDefault("INJECT_UNCONFINED_SYSTEMPATHS", true),
		ScopedContainerAccess:       envBoolOrDefault("SCOPED_CONTAINER_ACCESS", true),
		SelfContainerName:           strings.TrimSpace(envOrDefault("SELF_CONTAINER_NAME", "grimsel-docker-proxy")),
		AllowKVMDevice:              envBoolOrDefault("ALLOW_KVM_DEVICE", false),
		AllowHostNetwork:            envBoolOrDefault("ALLOW_HOST_NETWORK", false),
		StateFile:                   strings.TrimSpace(envOrDefault("STATE_FILE", "")),
		GrimselAdminURL:             strings.TrimRight(strings.TrimSpace(envOrDefault("GRIMSEL_ADMIN_URL", "")), "/"),
		GrimselAdminToken:           strings.TrimSpace(envOrDefault("GRIMSEL_ADMIN_TOKEN", "")),
		GrimselAgentURL:             strings.TrimRight(strings.TrimSpace(envOrDefault("GRIMSEL_AGENT_URL", "")), "/"),
		GrimselGroupID:              strings.TrimSpace(envOrDefault("GRIMSEL_GROUP_ID", defaultGrimselGroupID)),
		GrimselTokenTTLSecs:         defaultGrimselTokenTTLSecs,
		GrimselTokenAmbient:         envBoolOrDefault("GRIMSEL_TOKEN_AMBIENT", true),
	}
	if cfg.GrimselAgentURL == "" {
		cfg.GrimselAgentURL = cfg.GrimselAdminURL
	}
	if cfg.GrimselGroupID == "" {
		cfg.GrimselGroupID = defaultGrimselGroupID
	}

	if rawTTL := strings.TrimSpace(os.Getenv("GRIMSEL_TOKEN_TTL_SECS")); rawTTL != "" {
		ttl, err := strconv.Atoi(rawTTL)
		if err != nil || ttl <= 0 {
			return cfg, fmt.Errorf("invalid GRIMSEL_TOKEN_TTL_SECS %q: must be positive integer", rawTTL)
		}
		cfg.GrimselTokenTTLSecs = ttl
	}

	if rawMode := strings.TrimSpace(os.Getenv("LISTEN_SOCK_MODE")); rawMode != "" {
		parsed, err := strconv.ParseUint(rawMode, 8, 32)
		if err != nil {
			return cfg, fmt.Errorf("invalid LISTEN_SOCK_MODE %q: %w", rawMode, err)
		}
		cfg.ListenSockMode = os.FileMode(parsed)
	}

	if rawGID := strings.TrimSpace(os.Getenv("LISTEN_SOCK_GID")); rawGID != "" {
		gid, err := strconv.Atoi(rawGID)
		if err != nil || gid < 0 {
			return cfg, fmt.Errorf("invalid LISTEN_SOCK_GID %q", rawGID)
		}
		cfg.ListenSockGID = gid
	}

	rawSecOpt := envOrDefault("INJECT_SECURITY_OPT", defaultInjectSecurityOpt)
	for _, opt := range splitCSV(rawSecOpt) {
		if isSystempathsSecurityOpt(opt) {
			if logger != nil {
				logger.Printf("warn ignoring %q in INJECT_SECURITY_OPT: Docker Engine expects MaskedPaths=[]/ReadonlyPaths=[] via INJECT_UNCONFINED_SYSTEMPATHS=true", opt)
			}
			continue
		}
		cfg.InjectSecurityOpt = append(cfg.InjectSecurityOpt, opt)
	}

	rawTmpfs, tmpfsSet := os.LookupEnv("INJECT_STATE_TMPFS")
	if !tmpfsSet {
		rawTmpfs = defaultInjectStateTmpfs
	}
	tmpfsSpecs, err := parseTmpfsSpecs(rawTmpfs)
	if err != nil {
		return cfg, fmt.Errorf("invalid INJECT_STATE_TMPFS: %w", err)
	}
	cfg.InjectStateTmpfs = tmpfsSpecs

	return cfg, nil
}

func envOrDefault(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func envBoolOrDefault(key string, def bool) bool {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// parseTmpfsSpecs parses semicolon-separated `<abs-path>:<mount-opts>` entries.
// Semicolons are used as entry delimiters because mount options themselves contain commas
// (e.g. `/tmp/grimsel-box-state:rw,mode=1777,exec;/tmp/grimsel-agent-home:rw,mode=1777`).
func parseTmpfsSpecs(raw string) ([]TmpfsSpec, error) {
	trimmedAll := strings.TrimSpace(raw)
	if trimmedAll == "" {
		return nil, nil
	}
	var specs []TmpfsSpec
	for _, entry := range strings.Split(trimmedAll, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		mountPath, mountOpts, hasColon := strings.Cut(entry, ":")
		mountPath = strings.TrimSpace(mountPath)
		mountOpts = strings.TrimSpace(mountOpts)
		if !hasColon || !strings.HasPrefix(mountPath, "/") || mountPath == "/" {
			return nil, fmt.Errorf("expected /abs/path:opts, got %q", entry)
		}
		specs = append(specs, TmpfsSpec{Path: mountPath, Options: mountOpts})
	}
	return specs, nil
}

func isSystempathsSecurityOpt(opt string) bool {
	norm := strings.ToLower(strings.TrimSpace(opt))
	return strings.HasPrefix(norm, "systempaths=") || strings.HasPrefix(norm, "systempaths:")
}

type cachedImageIDs struct {
	expiresAt time.Time
	ids       map[string]struct{}
}

// persistedTokenRecord stores non-secret metadata for a minted Grimsel ScopedToken bound to a container.
type persistedTokenRecord struct {
	TokenID        string `json:"token_id"`
	AgentID        string `json:"agent_id"`
	ConversationID string `json:"conversation_id"`
	GroupID        string `json:"group_id"`
	ExpiresAtUnix  int64  `json:"expires_at_unix"`
	IssuedAtUnix   int64  `json:"issued_at_unix"`
	ContainerName  string `json:"container_name,omitempty"`
	ContainerID    string `json:"container_id,omitempty"`
}

// DockerProxy is a security-hardened HTTP/1.1-over-Unix-Socket mutating proxy for Docker Engine API.
type DockerProxy struct {
	cfg            Config
	logger         *log.Logger
	transport      *http.Transport
	client           *http.Client
	grimselTransport *http.Transport
	grimselClient    *http.Client
	reverse          *httputil.ReverseProxy

	imgMu    sync.Mutex
	imgCache cachedImageIDs

	// Lock ordering: always acquire stateMu before tokMu; never hold tokMu across network or disk I/O.
	stateMu          sync.Mutex
	tokMu            sync.Mutex
	tokensByKey      map[string]string
	tokenKeysByID    map[string][]string
	recordsByTokenID map[string]persistedTokenRecord
}

// NewDockerProxy constructs a DockerProxy backed by the given upstream Docker Unix socket.
func NewDockerProxy(cfg Config, logger *log.Logger) *DockerProxy {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	// Normalize programmatic Grimsel and state defaults.
	cfg.StateFile = strings.TrimSpace(cfg.StateFile)
	if cfg.AllowedPullImagePrefixes == nil {
		cfg.AllowedPullImagePrefixes = splitCSV(defaultAllowedPullImagePrefixes)
	}
	cfg.GrimselAdminURL = strings.TrimRight(strings.TrimSpace(cfg.GrimselAdminURL), "/")
	cfg.GrimselAdminToken = strings.TrimSpace(cfg.GrimselAdminToken)
	cfg.GrimselAgentURL = strings.TrimRight(strings.TrimSpace(cfg.GrimselAgentURL), "/")
	if cfg.GrimselAgentURL == "" {
		cfg.GrimselAgentURL = cfg.GrimselAdminURL
	}
	cfg.GrimselGroupID = strings.TrimSpace(cfg.GrimselGroupID)
	if cfg.GrimselGroupID == "" {
		cfg.GrimselGroupID = defaultGrimselGroupID
	}
	if cfg.GrimselTokenTTLSecs <= 0 {
		cfg.GrimselTokenTTLSecs = defaultGrimselTokenTTLSecs
	}

	// Strip any accidentally passed systempaths=* from programmatic callers as well.
	filteredSecOpt := make([]string, 0, len(cfg.InjectSecurityOpt))
	for _, opt := range cfg.InjectSecurityOpt {
		if isSystempathsSecurityOpt(opt) {
			continue
		}
		filteredSecOpt = append(filteredSecOpt, opt)
	}
	cfg.InjectSecurityOpt = filteredSecOpt

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", cfg.UpstreamSock)
		},
		DisableCompression:    true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 0, // Allow long-running streaming/wait/pull requests.
	}

	grimselTr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   grimselHTTPTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: grimselHTTPTimeout,
	}

	upstreamURL := &url.URL{Scheme: "http", Host: "docker"}
	rp := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = upstreamURL.Scheme
			req.URL.Host = upstreamURL.Host
			if req.Host == "" {
				req.Host = "docker"
			}
		},
		Transport:     tr,
		FlushInterval: -1, // Immediately flush streaming logs/events/pull output.
		ErrorLog:      logger,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			logger.Printf("audit action=upstream_error method=%s path=%s err=%q", r.Method, r.URL.Path, err.Error())
			writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream docker daemon unreachable")
		},
	}

	p := &DockerProxy{
		cfg:       cfg,
		logger:    logger,
		transport: tr,
		client: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Second,
		},
		grimselTransport: grimselTr,
		grimselClient: &http.Client{
			Transport: grimselTr,
			Timeout:   grimselHTTPTimeout,
		},
		reverse:          rp,
		tokensByKey:      make(map[string]string),
		tokenKeysByID:    make(map[string][]string),
		recordsByTokenID: make(map[string]persistedTokenRecord),
	}
	if cfg.StateFile != "" {
		p.loadTokenState()
	}
	return p
}

// Close releases idle upstream and Grimsel HTTP connections.
func (p *DockerProxy) Close() {
	p.transport.CloseIdleConnections()
	p.grimselTransport.CloseIdleConnections()
}

func writeDockerError(w http.ResponseWriter, status int, msg string) {
	payload, _ := json.Marshal(map[string]string{"message": msg})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// ---------------------------------------------------------------------------
// Strict JSON decoding & canonicalization
// ---------------------------------------------------------------------------

// foldKey computes a Unicode simple-case-folded canonical key equivalent to Go's
// strings.EqualFold matching used by Docker Engine's encoding/json struct decoder
// (including non-ASCII folds such as U+017F long-s -> 's' and U+212A Kelvin -> 'k').
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 128 {
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			b.WriteRune(r)
			continue
		}
		minR := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f >= 'A' && f <= 'Z' {
				f += 'a' - 'A'
			}
			if f < minR {
				minR = f
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}

// decodeStrictJSONObject parses raw JSON bytes into a top-level object using token walking.
// It rejects any non-object root, trailing tokens, excessive nesting, or duplicate keys
// (both exact duplicates and case-insensitive / Unicode case-folding collisions) at any depth.
func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected top-level JSON object")
	}

	obj, err := decodeStrictObjectBody(dec, 1)
	if err != nil {
		return nil, err
	}

	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("trailing invalid JSON: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return obj, nil
}

func decodeStrictObjectBody(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	obj := make(map[string]any)
	seenFolded := make(map[string]struct{})

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid JSON object key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("expected string key in JSON object")
		}
		folded := foldKey(key)
		if _, dup := seenFolded[folded]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		seenFolded[folded] = struct{}{}

		val, err := decodeStrictValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		obj[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("unterminated JSON object: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, fmt.Errorf("expected '}' closing JSON object, got %v", endTok)
	}
	return obj, nil
}

func decodeStrictArrayBody(dec *json.Decoder, depth int) ([]any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	arr := make([]any, 0)
	for dec.More() {
		val, err := decodeStrictValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("unterminated JSON array: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
		return nil, fmt.Errorf("expected ']' closing JSON array, got %v", endTok)
	}
	return arr, nil
}

func decodeStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON value: %w", err)
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			return decodeStrictObjectBody(dec, depth)
		case '[':
			return decodeStrictArrayBody(dec, depth)
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", v)
		}
	default:
		return v, nil
	}
}

// getFieldCI looks up a key in m using case-insensitive / case-folding matching.
func getFieldCI(m map[string]any, name string) (string, any, bool) {
	if m == nil {
		return "", nil, false
	}
	if v, ok := m[name]; ok {
		return name, v, true
	}
	want := foldKey(name)
	for k, v := range m {
		if foldKey(k) == want {
			return k, v, true
		}
	}
	return "", nil, false
}

func canonicalizeKeys(m map[string]any, canonical []string) {
	if m == nil {
		return
	}
	want := make(map[string]string, len(canonical))
	for _, c := range canonical {
		want[foldKey(c)] = c
	}
	type rename struct {
		oldKey string
		newKey string
		val    any
	}
	var renames []rename
	for k, v := range m {
		if target, ok := want[foldKey(k)]; ok && k != target {
			renames = append(renames, rename{oldKey: k, newKey: target, val: v})
		}
	}
	for _, r := range renames {
		delete(m, r.oldKey)
		m[r.newKey] = r.val
	}
}

func canonicalizeContainerCreatePayload(payload map[string]any) {
	canonicalizeKeys(payload, []string{
		"HostConfig",
		"Image",
		"Labels",
		"Env",
		"Volumes",
		"Entrypoint",
		"Cmd",
		"User",
		"WorkingDir",
		"ExposedPorts",
		"NetworkingConfig",
	})
	hc, ok := payload["HostConfig"].(map[string]any)
	if !ok || hc == nil {
		return
	}
	canonicalizeKeys(hc, []string{
		"Privileged",
		"Binds",
		"Mounts",
		"CapAdd",
		"CapDrop",
		"SecurityOpt",
		"MaskedPaths",
		"ReadonlyPaths",
		"Tmpfs",
		"Devices",
		"DeviceCgroupRules",
		"GroupAdd",
		"NetworkMode",
		"PidMode",
		"IpcMode",
		"UTSMode",
		"UsernsMode",
		"CgroupnsMode",
		"VolumesFrom",
		"Init",
		"PortBindings",
		"ExtraHosts",
	})
	if mounts, ok := hc["Mounts"].([]any); ok {
		for _, item := range mounts {
			m, ok := item.(map[string]any)
			if !ok || m == nil {
				continue
			}
			canonicalizeKeys(m, []string{
				"Type",
				"Source",
				"Target",
				"ReadOnly",
				"BindOptions",
				"VolumeOptions",
				"TmpfsOptions",
			})
			if vo, ok := m["VolumeOptions"].(map[string]any); ok && vo != nil {
				canonicalizeKeys(vo, []string{"NoCopy", "Labels", "DriverConfig"})
				if dc, ok := vo["DriverConfig"].(map[string]any); ok && dc != nil {
					canonicalizeKeys(dc, []string{"Name", "Options"})
				}
			}
		}
	}
	if devices, ok := hc["Devices"].([]any); ok {
		for _, item := range devices {
			d, ok := item.(map[string]any)
			if !ok || d == nil {
				continue
			}
			canonicalizeKeys(d, []string{
				"PathOnHost",
				"PathInContainer",
				"CgroupPermissions",
			})
		}
	}
}

func canonicalizeExecCreatePayload(payload map[string]any) {
	canonicalizeKeys(payload, []string{
		"Privileged",
		"Cmd",
		"User",
		"Env",
		"AttachStdin",
		"AttachStdout",
		"AttachStderr",
		"Tty",
		"WorkingDir",
		"DetachKeys",
	})
}

func canonicalizeVolumeCreatePayload(payload map[string]any) {
	canonicalizeKeys(payload, []string{
		"Name",
		"Driver",
		"DriverOpts",
		"Labels",
	})
}

// ---------------------------------------------------------------------------
// Path normalization & ServeHTTP router
// ---------------------------------------------------------------------------

// stripAPIVersion strips an optional leading /v<major>.<minor> prefix from a Docker API path.
func stripAPIVersion(rawPath string) string {
	m := apiVersionPrefixRE.FindStringSubmatch(rawPath)
	if len(m) == 2 {
		if m[1] == "" {
			return "/"
		}
		return m[1]
	}
	return rawPath
}

func hasPathConfusion(req *http.Request) bool {
	rawPath := req.URL.Path
	escaped := strings.ToLower(req.URL.EscapedPath())
	if strings.Contains(rawPath, "//") || strings.Contains(rawPath, `\`) {
		return true
	}
	if strings.Contains(escaped, "%5c") || strings.Contains(escaped, "%2e") {
		return true
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." || seg == "." {
			return true
		}
	}
	return false
}

func segmentHasEncodedSlash(req *http.Request) bool {
	return strings.Contains(strings.ToLower(req.URL.EscapedPath()), "%2f")
}

// ServeHTTP enforces security policies, mutates matched Grimsel container create calls,
// and reverse-proxies authorized Docker Engine API traffic to the upstream Unix socket.
func (p *DockerProxy) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if hasPathConfusion(req) {
		p.logger.Printf("audit action=deny method=%s path=%q reason=%q status=403", req.Method, req.URL.Path, "path confusion rejected")
		writeDockerError(w, http.StatusForbidden, "grimsel-docker-proxy: malformed path rejected")
		return
	}

	normPath := stripAPIVersion(req.URL.Path)

	// 0. Lightweight local-only /healthz verifying upstream Docker ping and STATE_FILE writability.
	if (req.Method == http.MethodGet || req.Method == http.MethodHead) && normPath == "/healthz" {
		p.handleHealthz(w, req)
		return
	}

	// 1. Always intercept POST /containers/create for security guardrails & targeted mutation.
	if req.Method == http.MethodPost && normPath == "/containers/create" {
		p.handleContainerCreate(w, req)
		return
	}

	// 2. Always enforce strict JSON & non-privileged exec guardrail on POST /containers/{id}/exec.
	if req.Method == http.MethodPost && strings.HasPrefix(normPath, "/containers/") && strings.HasSuffix(normPath, "/exec") {
		if segmentHasEncodedSlash(req) {
			p.deny(w, req, "encoded slash in container path")
			return
		}
		p.handleContainerExecCreate(w, req, normPath)
		return
	}

	// 3. Always enforce strict JSON & DriverOpts guardrails on POST /volumes/create.
	if req.Method == http.MethodPost && normPath == "/volumes/create" {
		p.handleVolumeCreate(w, req)
		return
	}

	// 4. When scoped access is disabled, still intercept DELETE /containers/{id} for Grimsel token revocation.
	if !p.cfg.ScopedContainerAccess {
		if p.cfg.grimselMintingEnabled() && req.Method == http.MethodDelete && strings.HasPrefix(normPath, "/containers/") {
			parts := strings.Split(strings.TrimPrefix(normPath, "/"), "/")
			if len(parts) == 2 && parts[0] == "containers" && parts[1] != "prune" && !segmentHasEncodedSlash(req) {
				p.handleUnscopedContainerDelete(w, req, parts[1])
				return
			}
		}
		p.reverse.ServeHTTP(w, req)
		return
	}

	// 5. Scoped access policy enforcement.
	p.handleScopedRequest(w, req, normPath)
}

func (p *DockerProxy) deny(w http.ResponseWriter, req *http.Request, reason string) {
	p.logger.Printf("audit action=deny method=%s path=%s reason=%q status=403", req.Method, req.URL.Path, reason)
	writeDockerError(w, http.StatusForbidden, "grimsel-docker-proxy: "+reason)
}

// ---------------------------------------------------------------------------
// POST /containers/create
// ---------------------------------------------------------------------------

func (p *DockerProxy) handleContainerCreate(w http.ResponseWriter, req *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(req.Body, maxCreateBodyBytes+1))
	_ = req.Body.Close()
	if err != nil {
		writeDockerError(w, http.StatusBadRequest, "grimsel-docker-proxy: failed to read request body")
		return
	}
	if int64(len(rawBody)) > maxCreateBodyBytes {
		writeDockerError(w, http.StatusRequestEntityTooLarge, "grimsel-docker-proxy: request body too large")
		return
	}

	queryVals, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		writeDockerError(w, http.StatusBadRequest, "grimsel-docker-proxy: invalid query string")
		return
	}
	if len(queryVals["name"]) > 1 {
		p.deny(w, req, "duplicate container name query parameter is forbidden")
		return
	}
	containerName := strings.TrimSpace(queryVals.Get("name"))

	payload, err := decodeStrictJSONObject(rawBody)
	if err != nil {
		p.logger.Printf("audit action=create method=POST path=%s name=%q reason=%q status=400",
			req.URL.Path, containerName, err.Error())
		writeDockerError(w, http.StatusBadRequest, "grimsel-docker-proxy: invalid JSON body for container create: "+err.Error())
		return
	}
	canonicalizeContainerCreatePayload(payload)

	imageRef, _ := payload["Image"].(string)

	// Under scoped container access, container creation MUST target TARGET_CONTAINER_PREFIX.
	if p.cfg.ScopedContainerAccess {
		if p.cfg.TargetContainerPrefix == "" || !strings.HasPrefix(containerName, p.cfg.TargetContainerPrefix) || p.isProtectedSelfName(containerName) {
			p.logger.Printf("audit action=create method=POST path=%s name=%q image=%q matched=false reason=%q status=403",
				req.URL.Path, containerName, imageRef, "container create name outside scoped prefix")
			writeDockerError(w, http.StatusForbidden, "grimsel-docker-proxy: container create name must start with TARGET_CONTAINER_PREFIX")
			return
		}
	}

	// Enforce mandatory security guardrails on the canonicalized payload before any mutation.
	if violation := p.checkContainerCreateSecurity(payload); violation != "" {
		p.logger.Printf("audit action=create method=POST path=%s name=%q image=%q matched=false reason=%q status=403",
			req.URL.Path, containerName, imageRef, violation)
		writeDockerError(w, http.StatusForbidden, "grimsel-docker-proxy: "+violation)
		return
	}

	matched := p.matchesTargetContainerCreate(req.Context(), containerName, imageRef, payload)
	mutated := false
	mintedTokenID := ""
	mintedAgentID := ""
	resolvedConvID := ""
	convSource := ""

	if matched {
		p.mutateGrimselContainerCreate(payload)
		mutated = true

		resolvedConvID, convSource = resolveConversationID(containerName, p.cfg.TargetContainerPrefix, payload)
		injectConversationEnv(payload, resolvedConvID)

		if p.cfg.grimselMintingEnabled() {
			agentID := "oh-sb-" + resolvedConvID
			tokResp, err := p.mintGrimselSandboxToken(req.Context(), containerName, agentID, resolvedConvID)
			if err != nil {
				p.logger.Printf("audit action=grimsel_mint_error method=POST path=%s name=%q agent_id=%q conversation_id=%q err=%q status=502",
					req.URL.Path, containerName, agentID, resolvedConvID, err.Error())
				writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: failed to mint per-sandbox Grimsel token")
				return
			}
			nowUnix := time.Now().Unix()
			issuedAtUnix := nowUnix
			if tokResp.CreatedAtNs > 0 {
				issuedAtUnix = tokResp.CreatedAtNs / 1_000_000_000
			}
			expiresAtUnix := issuedAtUnix + int64(p.cfg.GrimselTokenTTLSecs)
			if tokResp.ExpiresAtNs != nil && *tokResp.ExpiresAtNs > 0 {
				expiresAtUnix = *tokResp.ExpiresAtNs / 1_000_000_000
			}
			mintedTokenID = tokResp.TokenID
			mintedAgentID = agentID
			p.trackSandboxTokenRecord(persistedTokenRecord{
				TokenID:        mintedTokenID,
				AgentID:        agentID,
				ConversationID: resolvedConvID,
				GroupID:        p.cfg.GrimselGroupID,
				ExpiresAtUnix:  expiresAtUnix,
				IssuedAtUnix:   issuedAtUnix,
				ContainerName:  containerName,
			}, containerName)
			p.injectGrimselEnv(payload, agentID, resolvedConvID, tokResp.Token)
		}
	}

	// Always forward the re-marshaled canonicalized JSON payload, never raw unvalidated bytes.
	outBody, err := json.Marshal(payload)
	if err != nil {
		if mintedTokenID != "" {
			p.revokeTrackedTokenByID(mintedTokenID, containerName, "marshal_error")
		}
		writeDockerError(w, http.StatusInternalServerError, "grimsel-docker-proxy: failed to serialize container create payload")
		return
	}

	req.Body = io.NopCloser(bytes.NewReader(outBody))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(outBody)), nil
	}
	req.ContentLength = int64(len(outBody))
	req.TransferEncoding = nil
	req.Header.Del("Transfer-Encoding")
	req.Header.Set("Content-Length", strconv.Itoa(len(outBody)))

	resp, respBody, err := p.roundTripUpstreamBuffered(req, maxCreateRespCaptureBytes)
	if err != nil {
		if mintedTokenID != "" {
			p.revokeTrackedTokenByID(mintedTokenID, containerName, "upstream_error")
		}
		if errors.Is(err, context.Canceled) {
			return
		}
		p.logger.Printf("audit action=upstream_error method=%s path=%s err=%q", req.Method, req.URL.Path, err.Error())
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream docker daemon unreachable")
		return
	}
	status := resp.StatusCode

	if mintedTokenID != "" {
		if status >= 200 && status < 300 {
			var created struct {
				ID string `json:"Id"`
			}
			if err := json.Unmarshal(respBody, &created); err == nil && strings.TrimSpace(created.ID) != "" {
				cid := strings.TrimSpace(created.ID)
				p.bindSandboxTokenContainerID(mintedTokenID, cid)
			}
			p.logger.Printf("audit action=grimsel_mint name=%q agent_id=%q conversation_id=%q conv_source=%q token_id=%q status=ok",
				containerName, mintedAgentID, resolvedConvID, convSource, mintedTokenID)
		} else {
			p.revokeTrackedTokenByID(mintedTokenID, containerName, fmt.Sprintf("create_status_%d", status))
		}
	}

	p.logger.Printf("audit action=create method=POST path=%s name=%q image=%q matched=%t mutated=%t status=%d",
		req.URL.Path, containerName, imageRef, matched, mutated, status)
	copyHeadersAndWrite(w, resp.Header, status, respBody)
}

func (p *DockerProxy) checkContainerCreateSecurity(payload map[string]any) string {
	_, hcRaw, exists := getFieldCI(payload, "HostConfig")
	if !exists || hcRaw == nil {
		return ""
	}
	hc, ok := hcRaw.(map[string]any)
	if !ok {
		return "invalid HostConfig object"
	}

	// 1. Privileged=true is always forbidden (fail closed on non-bool).
	if _, privRaw, hasPriv := getFieldCI(hc, "Privileged"); hasPriv && privRaw != nil {
		priv, ok := privRaw.(bool)
		if !ok {
			return "HostConfig.Privileged must be a boolean"
		}
		if priv {
			return "Privileged=true containers are forbidden"
		}
	}

	// 2. Dangerous Linux capabilities are forbidden.
	if _, capsRaw, hasCaps := getFieldCI(hc, "CapAdd"); hasCaps && capsRaw != nil {
		caps, ok := capsRaw.([]any)
		if !ok {
			return "invalid HostConfig.CapAdd"
		}
		for _, item := range caps {
			capStr, ok := item.(string)
			if !ok {
				return "invalid HostConfig.CapAdd entry"
			}
			norm := strings.ToUpper(strings.TrimSpace(capStr))
			norm = strings.TrimPrefix(norm, "CAP_")
			if _, denied := dangerousCaps[norm]; denied {
				return fmt.Sprintf("dangerous capability CapAdd=%q is forbidden", capStr)
			}
		}
	}

	// 3. Reject caller-supplied SecurityOpt, MaskedPaths, or ReadonlyPaths.
	// Note: For MaskedPaths/ReadonlyPaths, even an empty array `[]` disables Docker's
	// default procfs masking/readonly protections, so ANY non-nil value is rejected.
	if _, secRaw, hasSec := getFieldCI(hc, "SecurityOpt"); hasSec && secRaw != nil {
		secList, ok := secRaw.([]any)
		if !ok || len(secList) > 0 {
			return "caller-supplied HostConfig.SecurityOpt is forbidden"
		}
	}
	if _, mpRaw, hasMP := getFieldCI(hc, "MaskedPaths"); hasMP && mpRaw != nil {
		return "caller-supplied HostConfig.MaskedPaths is forbidden"
	}
	if _, rpRaw, hasRP := getFieldCI(hc, "ReadonlyPaths"); hasRP && rpRaw != nil {
		return "caller-supplied HostConfig.ReadonlyPaths is forbidden"
	}

	// 4. Reject host Devices (unless strictly /dev/kvm when ALLOW_KVM_DEVICE=true).
	if _, devRaw, hasDev := getFieldCI(hc, "Devices"); hasDev && devRaw != nil {
		devs, ok := devRaw.([]any)
		if !ok {
			return "invalid HostConfig.Devices"
		}
		for _, item := range devs {
			if !p.cfg.AllowKVMDevice || !isAllowedKVMDevice(item) {
				return "HostConfig.Devices is forbidden"
			}
		}
	}

	// 5. Reject DeviceCgroupRules and GroupAdd.
	if _, dcrRaw, hasDCR := getFieldCI(hc, "DeviceCgroupRules"); hasDCR && dcrRaw != nil {
		dcr, ok := dcrRaw.([]any)
		if !ok || len(dcr) > 0 {
			return "HostConfig.DeviceCgroupRules is forbidden"
		}
	}
	if _, gaRaw, hasGA := getFieldCI(hc, "GroupAdd"); hasGA && gaRaw != nil {
		ga, ok := gaRaw.([]any)
		if !ok || len(ga) > 0 {
			return "HostConfig.GroupAdd is forbidden"
		}
	}

	// 6. Reject forbidden host bind mounts and socket exposures.
	if _, bindsRaw, hasBinds := getFieldCI(hc, "Binds"); hasBinds && bindsRaw != nil {
		binds, ok := bindsRaw.([]any)
		if !ok {
			return "invalid HostConfig.Binds"
		}
		for _, item := range binds {
			bindStr, ok := item.(string)
			if !ok {
				return "invalid HostConfig.Binds entry"
			}
			parts := strings.Split(bindStr, ":")
			src := ""
			dst := ""
			if len(parts) >= 1 {
				src = parts[0]
			}
			if len(parts) >= 2 {
				dst = parts[1]
			}
			if p.isForbiddenMountPath(src, true) || p.isForbiddenMountPath(dst, false) || p.isForbiddenSocketString(bindStr) {
				return "mounting forbidden host path or Docker socket into containers is forbidden"
			}
		}
	}

	if _, mountsRaw, hasMounts := getFieldCI(hc, "Mounts"); hasMounts && mountsRaw != nil {
		mounts, ok := mountsRaw.([]any)
		if !ok {
			return "invalid HostConfig.Mounts"
		}
		for _, item := range mounts {
			m, ok := item.(map[string]any)
			if !ok {
				return "invalid HostConfig.Mounts entry"
			}
			_, srcRaw, _ := getFieldCI(m, "Source")
			_, dstRaw, _ := getFieldCI(m, "Target")
			src, _ := srcRaw.(string)
			dst, _ := dstRaw.(string)
			if p.isForbiddenMountPath(src, true) || p.isForbiddenMountPath(dst, false) {
				return "mounting forbidden host path or Docker socket into containers is forbidden"
			}
			if _, voRaw, hasVO := getFieldCI(m, "VolumeOptions"); hasVO && voRaw != nil {
				vo, ok := voRaw.(map[string]any)
				if !ok {
					return "invalid Mount VolumeOptions"
				}
				if _, dcRaw, hasDC := getFieldCI(vo, "DriverConfig"); hasDC && dcRaw != nil {
					dc, ok := dcRaw.(map[string]any)
					if !ok {
						return "invalid Mount VolumeOptions.DriverConfig"
					}
					if _, nameRaw, hasName := getFieldCI(dc, "Name"); hasName && nameRaw != nil {
						drvName, ok := nameRaw.(string)
						if !ok || (strings.TrimSpace(drvName) != "" && strings.TrimSpace(drvName) != "local") {
							return "non-local Mount VolumeOptions.DriverConfig.Name is forbidden"
						}
					}
					if _, optsRaw, hasOpts := getFieldCI(dc, "Options"); hasOpts && optsRaw != nil {
						opts, ok := optsRaw.(map[string]any)
						if !ok || len(opts) > 0 {
							return "Mount VolumeOptions.DriverConfig.Options is forbidden"
						}
					}
				}
			}
		}
	}

	// 7. Reject VolumesFrom.
	if _, vfRaw, hasVF := getFieldCI(hc, "VolumesFrom"); hasVF && vfRaw != nil {
		vf, ok := vfRaw.([]any)
		if !ok || len(vf) > 0 {
			return "VolumesFrom is forbidden"
		}
	}

	// 8. Reject host/container namespace sharing across Pid, Ipc, UTS, Userns, Cgroupns.
	for _, nsField := range []string{"PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"} {
		if _, rawVal, has := getFieldCI(hc, nsField); has && rawVal != nil {
			val, ok := rawVal.(string)
			if !ok {
				return fmt.Sprintf("invalid %s value", nsField)
			}
			trimmed := strings.ToLower(strings.TrimSpace(val))
			if trimmed == "host" || strings.HasPrefix(trimmed, "container:") {
				return fmt.Sprintf("%s=%q is forbidden", nsField, val)
			}
		}
	}

	// 9. Reject NetworkMode=container:* always, and NetworkMode=host unless ALLOW_HOST_NETWORK=true.
	if _, rawVal, has := getFieldCI(hc, "NetworkMode"); has && rawVal != nil {
		val, ok := rawVal.(string)
		if !ok {
			return "invalid NetworkMode value"
		}
		trimmed := strings.ToLower(strings.TrimSpace(val))
		if strings.HasPrefix(trimmed, "container:") {
			return fmt.Sprintf("NetworkMode=%q is forbidden", val)
		}
		if trimmed == "host" && !p.cfg.AllowHostNetwork {
			return "NetworkMode=\"host\" is forbidden"
		}
	}

	return ""
}

func isAllowedKVMDevice(item any) bool {
	switch d := item.(type) {
	case map[string]any:
		_, hostRaw, _ := getFieldCI(d, "PathOnHost")
		_, contRaw, _ := getFieldCI(d, "PathInContainer")
		hostPath, ok := hostRaw.(string)
		if !ok || filepath.Clean(strings.TrimSpace(hostPath)) != "/dev/kvm" {
			return false
		}
		if contRaw != nil {
			contPath, ok := contRaw.(string)
			if !ok || (strings.TrimSpace(contPath) != "" && filepath.Clean(strings.TrimSpace(contPath)) != "/dev/kvm") {
				return false
			}
		}
		return true
	case string:
		parts := strings.Split(strings.TrimSpace(d), ":")
		if len(parts) < 1 || len(parts) > 3 {
			return false
		}
		if filepath.Clean(strings.TrimSpace(parts[0])) != "/dev/kvm" {
			return false
		}
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" && filepath.Clean(strings.TrimSpace(parts[1])) != "/dev/kvm" {
			return false
		}
		return true
	default:
		return false
	}
}

func (p *DockerProxy) isForbiddenSocketString(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.Contains(lower, "docker.sock") || strings.Contains(lower, "grimsel-docker-proxy")
}

func (p *DockerProxy) isForbiddenMountPath(raw string, isSource bool) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if p.isForbiddenSocketString(trimmed) {
		return true
	}

	// Reject relative host paths (contain '/' or '..') on source mounts while still allowing
	// plain named volume identifiers (e.g. "openhands-workspace-abc").
	if isSource && !strings.HasPrefix(trimmed, "/") {
		if strings.Contains(trimmed, "/") || strings.Contains(trimmed, "..") || strings.Contains(trimmed, `\`) {
			return true
		}
		return false
	}

	cleaned := filepath.Clean(trimmed)
	lowerCleaned := strings.ToLower(cleaned)

	// Block exact, parent-directory, or subpath exposure of upstream/listen sockets and STATE_FILE.
	for _, protectedPath := range []string{p.cfg.UpstreamSock, p.cfg.ListenSock, p.cfg.StateFile} {
		if protectedPath == "" {
			continue
		}
		protectedClean := filepath.Clean(protectedPath)
		if cleaned == protectedClean {
			return true
		}
		protectedDir := filepath.Dir(protectedClean)
		if isSource && protectedDir != "/" && protectedDir != "/tmp" && protectedDir != "." {
			if cleaned == protectedDir || strings.HasPrefix(protectedClean, cleaned+"/") || strings.HasPrefix(cleaned, protectedDir+"/") {
				return true
			}
		}
	}

	if isSource {
		if _, blocked := forbiddenSourceExactDirs[lowerCleaned]; blocked {
			return true
		}
		for _, prefix := range forbiddenSourcePrefixes {
			if lowerCleaned == prefix || strings.HasPrefix(lowerCleaned, prefix+"/") {
				return true
			}
		}
	}
	return false
}

// matchesTargetContainerCreate requires ALL THREE conditions:
// 1. Image matches TARGET_IMAGES (or resolved image ID / digest)
// 2. Labels[TARGET_LABEL_KEY] matches TARGET_IMAGES (or resolved image ID / digest)
// 3. Query parameter `name` starts with TARGET_CONTAINER_PREFIX
func (p *DockerProxy) matchesTargetContainerCreate(ctx context.Context, containerName, imageRef string, payload map[string]any) bool {
	if len(p.cfg.TargetImages) == 0 || p.cfg.TargetLabelKey == "" || p.cfg.TargetContainerPrefix == "" {
		return false
	}
	if !strings.HasPrefix(containerName, p.cfg.TargetContainerPrefix) {
		return false
	}
	if !p.matchesTargetImage(ctx, imageRef) {
		return false
	}
	_, labelsRaw, ok := getFieldCI(payload, "Labels")
	if !ok {
		return false
	}
	labels, ok := labelsRaw.(map[string]any)
	if !ok || labels == nil {
		return false
	}
	labelVal, ok := labels[p.cfg.TargetLabelKey].(string)
	if !ok || strings.TrimSpace(labelVal) == "" {
		return false
	}
	return p.matchesTargetImage(ctx, labelVal)
}

func (p *DockerProxy) matchesTargetImage(ctx context.Context, ref string) bool {
	candidate := strings.TrimSpace(ref)
	if candidate == "" {
		return false
	}
	for _, target := range p.cfg.TargetImages {
		if candidate == target {
			return true
		}
	}
	ids := p.resolveTargetImageIdentifiers(ctx)
	_, ok := ids[candidate]
	if ok {
		return true
	}
	if !strings.HasPrefix(candidate, "sha256:") {
		_, ok = ids["sha256:"+candidate]
	}
	return ok
}

func (p *DockerProxy) resolveTargetImageIdentifiers(ctx context.Context) map[string]struct{} {
	now := time.Now()
	p.imgMu.Lock()
	if p.imgCache.ids != nil && now.Before(p.imgCache.expiresAt) {
		ids := p.imgCache.ids
		p.imgMu.Unlock()
		return ids
	}
	p.imgMu.Unlock()

	resolved := make(map[string]struct{})
	for _, target := range p.cfg.TargetImages {
		resolved[target] = struct{}{}
		reqURL := "http://docker/images/" + url.PathEscape(target) + "/json"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			continue
		}
		resp, err := p.client.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			var info struct {
				ID          string   `json:"Id"`
				RepoTags    []string `json:"RepoTags"`
				RepoDigests []string `json:"RepoDigests"`
			}
			if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err == nil {
				if info.ID != "" {
					resolved[info.ID] = struct{}{}
					resolved[strings.TrimPrefix(info.ID, "sha256:")] = struct{}{}
				}
				for _, tag := range info.RepoTags {
					if tag != "" {
						resolved[tag] = struct{}{}
					}
				}
				for _, dig := range info.RepoDigests {
					if dig != "" {
						resolved[dig] = struct{}{}
					}
				}
			}
		}
		_ = resp.Body.Close()
	}

	p.imgMu.Lock()
	p.imgCache = cachedImageIDs{
		expiresAt: time.Now().Add(imageCacheTTL),
		ids:       resolved,
	}
	p.imgMu.Unlock()
	return resolved
}

func (p *DockerProxy) mutateGrimselContainerCreate(payload map[string]any) {
	hc, ok := payload["HostConfig"].(map[string]any)
	if !ok || hc == nil {
		hc = make(map[string]any)
		payload["HostConfig"] = hc
	}

	// 1. Inject vetted INJECT_SECURITY_OPT without duplicates (never adding systempaths=*).
	if len(p.cfg.InjectSecurityOpt) > 0 {
		var injected []string
		seen := make(map[string]struct{})
		for _, opt := range p.cfg.InjectSecurityOpt {
			if isSystempathsSecurityOpt(opt) {
				continue
			}
			canon := canonicalSecurityOpt(opt)
			if _, dup := seen[canon]; dup {
				continue
			}
			injected = append(injected, opt)
			seen[canon] = struct{}{}
		}
		hc["SecurityOpt"] = injected
	}

	// 2. Translate systempaths=unconfined to Docker Engine API fields: MaskedPaths=[] & ReadonlyPaths=[].
	if p.cfg.InjectUnconfinedSystempaths {
		hc["MaskedPaths"] = []string{}
		hc["ReadonlyPaths"] = []string{}
	}

	// 3. Ensure configured tmpfs entries exist while preserving any existing Tmpfs entries.
	if len(p.cfg.InjectStateTmpfs) > 0 {
		tmpfs, ok := hc["Tmpfs"].(map[string]any)
		if !ok || tmpfs == nil {
			tmpfs = make(map[string]any)
			hc["Tmpfs"] = tmpfs
		}
		for _, spec := range p.cfg.InjectStateTmpfs {
			if cur, exists := tmpfs[spec.Path]; !exists || cur == nil || strings.TrimSpace(fmt.Sprint(cur)) == "" {
				tmpfs[spec.Path] = spec.Options
			}
		}
	}
}

func canonicalSecurityOpt(opt string) string {
	norm := strings.ToLower(strings.TrimSpace(opt))
	if k, v, ok := strings.Cut(norm, ":"); ok {
		return k + "=" + v
	}
	return norm
}

// ---------------------------------------------------------------------------
// Per-Sandbox Grimsel Token Minting, Persistence & Revocation
// ---------------------------------------------------------------------------

type grimselMintResponse struct {
	TokenID     string `json:"token_id"`
	Token       string `json:"token"`
	AgentID     string `json:"agent_id"`
	GroupID     string `json:"group_id"`
	CreatedAtNs int64  `json:"created_at_ns,omitempty"`
	ExpiresAtNs *int64 `json:"expires_at_ns,omitempty"`
}

func sanitizeConversationID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range trimmed {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	for strings.Contains(out, "..") {
		out = strings.ReplaceAll(out, "..", "_")
	}
	out = strings.TrimLeft(out, ".")
	if len(out) > 96 {
		out = out[:96]
	}
	return out
}

func sanitizeSandboxSuffix(raw string) string {
	out := sanitizeConversationID(raw)
	if out == "" {
		return fmt.Sprintf("sb-%d", time.Now().UnixNano())
	}
	return out
}

func extractPayloadEnvStrings(payload map[string]any) []string {
	var env []string
	if rawEnv, ok := payload["Env"].([]any); ok {
		env = make([]string, 0, len(rawEnv))
		for _, item := range rawEnv {
			if s, ok := item.(string); ok {
				env = append(env, s)
			}
		}
	} else if strEnv, ok := payload["Env"].([]string); ok {
		env = append(env, strEnv...)
	}
	return env
}

// resolveConversationID resolves the true OpenHands conversation ID in strict priority order:
//  1. Container Labels["openhands.conversation_id"] or Labels["conversation_id"]
//  2. Container Env entry OPENHANDS_CONVERSATION_ID=... or CONVERSATION_ID=...
//  3. Fallback: sanitized container name suffix (oh-agent-server-<suffix>)
func resolveConversationID(containerName, containerPrefix string, payload map[string]any) (string, string) {
	if _, labelsRaw, ok := getFieldCI(payload, "Labels"); ok {
		if labels, ok := labelsRaw.(map[string]any); ok && labels != nil {
			for _, labelKey := range []string{"openhands.conversation_id", "conversation_id"} {
				if rawVal, exists := labels[labelKey]; exists {
					if strVal, ok := rawVal.(string); ok {
						if sanitized := sanitizeConversationID(strVal); sanitized != "" {
							return sanitized, "label:" + labelKey
						}
					}
				}
			}
		}
	}

	env := extractPayloadEnvStrings(payload)
	for _, envKey := range []string{"OPENHANDS_CONVERSATION_ID", "CONVERSATION_ID"} {
		for _, entry := range env {
			k, val, hasEq := strings.Cut(entry, "=")
			if hasEq && k == envKey {
				if sanitized := sanitizeConversationID(val); sanitized != "" {
					return sanitized, "env:" + envKey
				}
			}
		}
	}

	suffix := strings.TrimPrefix(containerName, containerPrefix)
	return sanitizeSandboxSuffix(suffix), "container_suffix"
}

func injectConversationEnv(payload map[string]any, conversationID string) {
	if strings.TrimSpace(conversationID) == "" {
		return
	}
	env := extractPayloadEnvStrings(payload)
	env = upsertEnvVar(env, "OPENHANDS_CONVERSATION_ID", conversationID, true)
	payload["Env"] = env
}

func (p *DockerProxy) mintGrimselSandboxToken(ctx context.Context, containerName, agentID, conversationID string) (*grimselMintResponse, error) {
	note := "grimsel-docker-proxy sandbox=" + containerName
	if conversationID != "" {
		note += " conversation_id=" + conversationID
	}
	reqPayload := map[string]any{
		"agent_id": agentID,
		"group_id": p.cfg.GrimselGroupID,
		"ambient":  p.cfg.GrimselTokenAmbient,
		"ttl_secs": p.cfg.GrimselTokenTTLSecs,
		"note":     note,
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, grimselHTTPTimeout)
	defer cancel()

	endpoint := p.cfg.GrimselAdminURL + "/v1/tokens"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.cfg.GrimselAdminToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.grimselClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("grimsel POST /v1/tokens failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read grimsel mint response: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("grimsel POST /v1/tokens returned HTTP %d", resp.StatusCode)
	}

	var parsed grimselMintResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("decode grimsel mint response: %w", err)
	}
	if strings.TrimSpace(parsed.TokenID) == "" || strings.TrimSpace(parsed.Token) == "" {
		return nil, errors.New("grimsel mint response missing token_id or token")
	}
	return &parsed, nil
}

func (p *DockerProxy) revokeGrimselToken(ctx context.Context, tokenID, target, reason string) {
	if !p.cfg.grimselMintingEnabled() || strings.TrimSpace(tokenID) == "" {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, grimselHTTPTimeout)
	defer cancel()

	endpoint := p.cfg.GrimselAdminURL + "/v1/tokens/" + url.PathEscape(tokenID)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodDelete, endpoint, nil)
	if err != nil {
		p.logger.Printf("audit action=grimsel_revoke_error token_id=%q target=%q reason=%q err=%q", tokenID, target, reason, err.Error())
		return
	}
	req.Header.Set("Authorization", "Bearer "+p.cfg.GrimselAdminToken)

	resp, err := p.grimselClient.Do(req)
	if err != nil {
		p.logger.Printf("audit action=grimsel_revoke_error token_id=%q target=%q reason=%q err=%q", tokenID, target, reason, err.Error())
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	p.logger.Printf("audit action=grimsel_revoke token_id=%q target=%q reason=%q status=%d", tokenID, target, reason, resp.StatusCode)
}

func (p *DockerProxy) indexTokenKeysLocked(tokenID string, keys ...string) {
	seen := make(map[string]struct{}, len(p.tokenKeysByID[tokenID]))
	for _, existing := range p.tokenKeysByID[tokenID] {
		seen[existing] = struct{}{}
	}
	for _, rawKey := range keys {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			continue
		}
		p.tokensByKey[k] = tokenID
		if _, exists := seen[k]; !exists {
			seen[k] = struct{}{}
			p.tokenKeysByID[tokenID] = append(p.tokenKeysByID[tokenID], k)
		}
	}
}

func (p *DockerProxy) trackSandboxTokenRecord(rec persistedTokenRecord, keys ...string) {
	if strings.TrimSpace(rec.TokenID) == "" {
		return
	}
	p.tokMu.Lock()
	p.recordsByTokenID[rec.TokenID] = rec
	p.indexTokenKeysLocked(rec.TokenID, keys...)
	p.tokMu.Unlock()
	if err := p.persistTokenState(); err != nil {
		p.logger.Printf("audit action=state_persist_error op=track token_id=%q err=%q", rec.TokenID, err.Error())
	}
}

func (p *DockerProxy) bindSandboxTokenContainerID(tokenID, containerID string) {
	tokenID = strings.TrimSpace(tokenID)
	containerID = strings.TrimSpace(containerID)
	if tokenID == "" || containerID == "" {
		return
	}
	p.tokMu.Lock()
	if rec, ok := p.recordsByTokenID[tokenID]; ok {
		rec.ContainerID = containerID
		p.recordsByTokenID[tokenID] = rec
	}
	keys := []string{containerID}
	if len(containerID) >= 12 {
		keys = append(keys, containerID[:12])
	}
	p.indexTokenKeysLocked(tokenID, keys...)
	p.tokMu.Unlock()
	if err := p.persistTokenState(); err != nil {
		p.logger.Printf("audit action=state_persist_error op=bind token_id=%q err=%q", tokenID, err.Error())
	}
}

func (p *DockerProxy) hasTrackedToken(key string) bool {
	k := strings.TrimSpace(key)
	if k == "" {
		return false
	}
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	if tid, ok := p.tokensByKey[k]; ok && tid != "" {
		return true
	}
	if len(k) > 12 {
		if tid, ok := p.tokensByKey[k[:12]]; ok && tid != "" {
			return true
		}
	}
	return false
}

func (p *DockerProxy) loadTokenState() {
	if p.cfg.StateFile == "" {
		return
	}
	raw, err := os.ReadFile(p.cfg.StateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		p.logger.Printf("audit action=state_load_error err=%q", err.Error())
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var entries map[string]persistedTokenRecord
	if err := json.Unmarshal(raw, &entries); err != nil {
		p.logger.Printf("audit action=state_load_error err=%q", err.Error())
		return
	}

	p.tokMu.Lock()
	loaded := 0
	for primaryKey, rec := range entries {
		tid := strings.TrimSpace(rec.TokenID)
		if tid == "" {
			continue
		}
		rec.TokenID = tid
		if strings.TrimSpace(rec.ContainerID) == "" && primaryKey != "" && primaryKey != rec.ContainerName {
			rec.ContainerID = primaryKey
		}
		p.recordsByTokenID[tid] = rec
		keys := make([]string, 0, 5)
		for _, cand := range []string{primaryKey, rec.ContainerID, rec.ContainerName} {
			c := strings.TrimSpace(cand)
			if c == "" {
				continue
			}
			keys = append(keys, c)
			if len(c) >= 12 && c != rec.ContainerName {
				keys = append(keys, c[:12])
			}
		}
		p.indexTokenKeysLocked(tid, keys...)
		loaded++
	}
	p.tokMu.Unlock()
	p.logger.Printf("audit action=state_load count=%d", loaded)
}

func (p *DockerProxy) persistTokenState() error {
	if p.cfg.StateFile == "" {
		return nil
	}
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	p.tokMu.Lock()
	snapshot := make(map[string]persistedTokenRecord, len(p.recordsByTokenID))
	for _, rec := range p.recordsByTokenID {
		primaryKey := strings.TrimSpace(rec.ContainerID)
		if primaryKey == "" {
			primaryKey = strings.TrimSpace(rec.ContainerName)
		}
		if primaryKey == "" {
			primaryKey = rec.TokenID
		}
		snapshot[primaryKey] = rec
	}
	p.tokMu.Unlock()

	return writeStateFileAtomic(p.cfg.StateFile, snapshot)
}

func writeStateFileAtomic(stateFile string, snapshot map[string]persistedTokenRecord) error {
	dir := filepath.Dir(stateFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state dir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal token state: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".tokens-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp state file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, stateFile); err != nil {
		return fmt.Errorf("rename state file: %w", err)
	}
	renamed = true

	// Best-effort parent directory fsync for crash durability.
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func checkStateFileWritable(stateFile string) error {
	trimmed := strings.TrimSpace(stateFile)
	if trimmed == "" {
		return nil
	}
	if fi, err := os.Lstat(trimmed); err == nil {
		if fi.IsDir() {
			return errors.New("STATE_FILE must be a file path, not a directory")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("STATE_FILE must not be a symlink")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(trimmed)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".healthcheck-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_, writeErr := tmp.Write([]byte("ok"))
	closeErr := tmp.Close()
	rmErr := os.Remove(tmpPath)
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return rmErr
}

func (p *DockerProxy) handleHealthz(w http.ResponseWriter, req *http.Request) {
	pingCtx, cancel := context.WithTimeout(req.Context(), 2*time.Second)
	defer cancel()

	upstreamOK := false
	upstreamErr := ""
	pingReq, err := http.NewRequestWithContext(pingCtx, http.MethodGet, "http://docker/_ping", nil)
	if err != nil {
		upstreamErr = err.Error()
	} else {
		resp, doErr := p.client.Do(pingReq)
		if doErr != nil {
			upstreamErr = doErr.Error()
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				upstreamOK = true
			} else {
				upstreamErr = fmt.Sprintf("upstream _ping returned HTTP %d", resp.StatusCode)
			}
		}
	}

	stateConfigured := p.cfg.StateFile != ""
	stateWritable := true
	stateErr := ""
	if stateConfigured {
		if err := checkStateFileWritable(p.cfg.StateFile); err != nil {
			stateWritable = false
			stateErr = err.Error()
		}
	}

	p.tokMu.Lock()
	trackedCount := len(p.recordsByTokenID)
	p.tokMu.Unlock()

	healthy := upstreamOK && stateWritable
	status := http.StatusOK
	body := map[string]any{
		"status":                "ok",
		"upstream":              "ok",
		"state_file_configured": stateConfigured,
		"state_file_writable":   stateWritable,
		"tracked_tokens":        trackedCount,
	}
	if !healthy {
		status = http.StatusServiceUnavailable
		body["status"] = "unhealthy"
		if !upstreamOK {
			body["upstream"] = "error"
			body["upstream_error"] = upstreamErr
		}
		if !stateWritable {
			body["state_file_error"] = stateErr
		}
	}

	payload, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)
	if req.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func (p *DockerProxy) revokeTrackedTokenByID(tokenID, target, reason string) {
	if tokenID == "" {
		return
	}
	changed := false
	p.tokMu.Lock()
	if keys, ok := p.tokenKeysByID[tokenID]; ok {
		for _, k := range keys {
			if p.tokensByKey[k] == tokenID {
				delete(p.tokensByKey, k)
			}
		}
		delete(p.tokenKeysByID, tokenID)
		changed = true
	}
	if _, ok := p.recordsByTokenID[tokenID]; ok {
		delete(p.recordsByTokenID, tokenID)
		changed = true
	}
	p.tokMu.Unlock()
	if changed {
		if err := p.persistTokenState(); err != nil {
			p.logger.Printf("audit action=state_persist_error op=revoke token_id=%q err=%q", tokenID, err.Error())
		}
	}
	p.revokeGrimselToken(context.Background(), tokenID, target, reason)
}

func (p *DockerProxy) revokeTokensForContainer(keys ...string) {
	if !p.cfg.grimselMintingEnabled() {
		return
	}
	seen := make(map[string]struct{})
	var tokenIDs []string
	targetLabel := ""

	p.tokMu.Lock()
	for _, rawKey := range keys {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			continue
		}
		if targetLabel == "" {
			targetLabel = k
		}
		candidates := []string{k}
		if len(k) > 12 {
			candidates = append(candidates, k[:12])
		}
		for _, cand := range candidates {
			if tid, ok := p.tokensByKey[cand]; ok && tid != "" {
				if _, dup := seen[tid]; !dup {
					seen[tid] = struct{}{}
					tokenIDs = append(tokenIDs, tid)
				}
			}
		}
	}
	for _, tid := range tokenIDs {
		for _, k := range p.tokenKeysByID[tid] {
			if p.tokensByKey[k] == tid {
				delete(p.tokensByKey, k)
			}
		}
		delete(p.tokenKeysByID, tid)
		delete(p.recordsByTokenID, tid)
	}
	p.tokMu.Unlock()

	if len(tokenIDs) > 0 {
		if err := p.persistTokenState(); err != nil {
			p.logger.Printf("audit action=state_persist_error op=container_delete target=%q err=%q", targetLabel, err.Error())
		}
	}

	for _, tid := range tokenIDs {
		p.revokeGrimselToken(context.Background(), tid, targetLabel, "container_delete")
	}
}

func (p *DockerProxy) injectGrimselEnv(payload map[string]any, agentID, conversationID, scopedToken string) {
	env := extractPayloadEnvStrings(payload)

	if p.cfg.GrimselAgentURL != "" {
		env = upsertEnvVar(env, "GRIMSEL_URL", p.cfg.GrimselAgentURL, false)
	}
	env = upsertEnvVar(env, "GRIMSEL_GROUP_ID", p.cfg.GrimselGroupID, true)
	env = upsertEnvVar(env, "GRIMSEL_AGENT_ID", agentID, true)
	env = upsertEnvVar(env, "GRIMSEL_SCOPED_TOKEN", scopedToken, true)
	env = upsertEnvVar(env, "OPENHANDS_CONVERSATION_ID", conversationID, true)

	payload["Env"] = env
}

func upsertEnvVar(env []string, key, val string, overwriteNonEmpty bool) []string {
	out := make([]string, 0, len(env)+1)
	found := false
	for _, entry := range env {
		k, existingVal, hasEq := strings.Cut(entry, "=")
		if k == key {
			if !found {
				if !overwriteNonEmpty && hasEq && strings.TrimSpace(existingVal) != "" {
					out = append(out, entry)
				} else {
					out = append(out, key+"="+val)
				}
				found = true
			}
			// Drop any duplicate entries for the same key.
			continue
		}
		out = append(out, entry)
	}
	if !found {
		out = append(out, key+"="+val)
	}
	return out
}

// ---------------------------------------------------------------------------
// POST /containers/{id}/exec
// ---------------------------------------------------------------------------

func (p *DockerProxy) handleContainerExecCreate(w http.ResponseWriter, req *http.Request, normPath string) {
	// Path is /containers/{id}/exec
	parts := strings.Split(strings.TrimPrefix(normPath, "/"), "/")
	if len(parts) != 3 || parts[0] != "containers" || parts[2] != "exec" {
		p.deny(w, req, "invalid container exec path")
		return
	}
	containerID := parts[1]
	if p.cfg.ScopedContainerAccess {
		ok, notFound, _, _, err := p.inspectContainerScope(req.Context(), containerID)
		if err != nil {
			writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream inspect failed")
			return
		}
		if !ok && !(notFound && strings.HasPrefix(containerID, p.cfg.TargetContainerPrefix)) {
			p.deny(w, req, "container outside scoped access policy")
			return
		}
	}

	rawBody, err := io.ReadAll(io.LimitReader(req.Body, maxCreateBodyBytes+1))
	_ = req.Body.Close()
	if err != nil {
		writeDockerError(w, http.StatusBadRequest, "grimsel-docker-proxy: failed to read exec request body")
		return
	}
	if int64(len(rawBody)) > maxCreateBodyBytes {
		writeDockerError(w, http.StatusRequestEntityTooLarge, "grimsel-docker-proxy: exec request body too large")
		return
	}

	execReq, err := decodeStrictJSONObject(rawBody)
	if err != nil {
		p.logger.Printf("audit action=exec_create method=POST path=%s target=%q reason=%q status=400",
			req.URL.Path, containerID, err.Error())
		writeDockerError(w, http.StatusBadRequest, "grimsel-docker-proxy: invalid JSON body for exec create: "+err.Error())
		return
	}
	canonicalizeExecCreatePayload(execReq)

	if _, privRaw, hasPriv := getFieldCI(execReq, "Privileged"); hasPriv && privRaw != nil {
		priv, ok := privRaw.(bool)
		if !ok {
			writeDockerError(w, http.StatusBadRequest, "grimsel-docker-proxy: Privileged must be a boolean")
			return
		}
		if priv {
			p.deny(w, req, "Privileged=true exec is forbidden")
			return
		}
	}

	outBody, err := json.Marshal(execReq)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, "grimsel-docker-proxy: failed to serialize exec create payload")
		return
	}

	req.Body = io.NopCloser(bytes.NewReader(outBody))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(outBody)), nil
	}
	req.ContentLength = int64(len(outBody))
	req.TransferEncoding = nil
	req.Header.Del("Transfer-Encoding")
	req.Header.Set("Content-Length", strconv.Itoa(len(outBody)))

	cw := &responseStatusRecorder{ResponseWriter: w}
	p.reverse.ServeHTTP(cw, req)
	p.logger.Printf("audit action=lifecycle method=POST path=%s target=%q status=%d", req.URL.Path, containerID, cw.codeOr200())
}

// ---------------------------------------------------------------------------
// POST /volumes/create
// ---------------------------------------------------------------------------

func (p *DockerProxy) handleVolumeCreate(w http.ResponseWriter, req *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(req.Body, maxVolumeCreateBodyBytes+1))
	_ = req.Body.Close()
	if err != nil {
		writeDockerError(w, http.StatusBadRequest, "grimsel-docker-proxy: failed to read volume create body")
		return
	}
	if int64(len(rawBody)) > maxVolumeCreateBodyBytes {
		writeDockerError(w, http.StatusRequestEntityTooLarge, "grimsel-docker-proxy: volume create body too large")
		return
	}

	volReq, err := decodeStrictJSONObject(rawBody)
	if err != nil {
		p.logger.Printf("audit action=volume_create method=POST path=%s reason=%q status=400", req.URL.Path, err.Error())
		writeDockerError(w, http.StatusBadRequest, "grimsel-docker-proxy: invalid JSON body for volume create: "+err.Error())
		return
	}
	canonicalizeVolumeCreatePayload(volReq)

	_, nameRaw, _ := getFieldCI(volReq, "Name")
	volName, _ := nameRaw.(string)
	if p.cfg.ScopedContainerAccess {
		if !p.isAllowedVolumeName(volName) {
			p.deny(w, req, "volume create restricted to ALLOWED_VOLUME_PREFIX")
			return
		}
	}

	if _, drvRaw, hasDrv := getFieldCI(volReq, "Driver"); hasDrv && drvRaw != nil {
		drv, ok := drvRaw.(string)
		if !ok {
			p.deny(w, req, "volume Driver must be a string")
			return
		}
		trimmedDrv := strings.TrimSpace(drv)
		if trimmedDrv != "" && trimmedDrv != "local" {
			p.deny(w, req, "volume Driver must be empty or local")
			return
		}
	}

	if _, optsRaw, hasOpts := getFieldCI(volReq, "DriverOpts"); hasOpts && optsRaw != nil {
		opts, ok := optsRaw.(map[string]any)
		if !ok || len(opts) > 0 {
			p.deny(w, req, "volume DriverOpts are forbidden")
			return
		}
	}

	outBody, err := json.Marshal(volReq)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, "grimsel-docker-proxy: failed to serialize volume create payload")
		return
	}

	req.Body = io.NopCloser(bytes.NewReader(outBody))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(outBody)), nil
	}
	req.ContentLength = int64(len(outBody))
	req.TransferEncoding = nil
	req.Header.Del("Transfer-Encoding")
	req.Header.Set("Content-Length", strconv.Itoa(len(outBody)))

	cw := &responseStatusRecorder{ResponseWriter: w}
	p.reverse.ServeHTTP(cw, req)
	p.logger.Printf("audit action=volume_create method=POST path=%s target=%q status=%d", req.URL.Path, volName, cw.codeOr200())
}

// ---------------------------------------------------------------------------
// Scoped access & container lifecycle endpoints
// ---------------------------------------------------------------------------

func (p *DockerProxy) handleUnscopedContainerDelete(w http.ResponseWriter, req *http.Request, containerID string) {
	_, _, resolvedID, resolvedName, _ := p.inspectContainerScope(req.Context(), containerID)
	resp, respBody, err := p.roundTripUpstreamBuffered(req, 1<<20)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		p.logger.Printf("audit action=upstream_error method=%s path=%s err=%q", req.Method, req.URL.Path, err.Error())
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream docker daemon unreachable")
		return
	}
	status := resp.StatusCode
	if (status >= 200 && status < 300) || status == http.StatusNotFound {
		p.revokeTokensForContainer(containerID, resolvedID, resolvedName)
	}
	p.logger.Printf("audit action=lifecycle method=DELETE path=%s target=%q status=%d", req.URL.Path, containerID, status)
	copyHeadersAndWrite(w, resp.Header, status, respBody)
}

func (p *DockerProxy) handleScopedRequest(w http.ResponseWriter, req *http.Request, normPath string) {
	// Read-only cluster metadata endpoints.
	switch {
	case (req.Method == http.MethodGet || req.Method == http.MethodHead) && normPath == "/_ping":
		p.reverse.ServeHTTP(w, req)
		return
	case req.Method == http.MethodGet && (normPath == "/version" || normPath == "/info" || normPath == "/events"):
		p.reverse.ServeHTTP(w, req)
		return
	case req.Method == http.MethodGet && (normPath == "/images/json" || strings.HasPrefix(normPath, "/images/")):
		p.reverse.ServeHTTP(w, req)
		return
	case req.Method == http.MethodGet && (normPath == "/networks" || strings.HasPrefix(normPath, "/networks/")):
		p.reverse.ServeHTTP(w, req)
		return
	case req.Method == http.MethodGet && normPath == "/containers/json":
		p.handleScopedContainerList(w, req)
		return
	case req.Method == http.MethodPost && normPath == "/images/create":
		fromImage := strings.TrimSpace(req.URL.Query().Get("fromImage"))
		tag := strings.TrimSpace(req.URL.Query().Get("tag"))
		fullRef := fromImage
		if tag != "" && !strings.Contains(fromImage, ":") {
			fullRef = fromImage + ":" + tag
		}
		if p.matchesTargetImage(req.Context(), fullRef) ||
			p.matchesTargetImage(req.Context(), fromImage) ||
			p.matchesAllowedPullImage(fullRef) ||
			p.matchesAllowedPullImage(fromImage) {
			p.reverse.ServeHTTP(w, req)
			return
		}
		p.deny(w, req, "image pull restricted to TARGET_IMAGES and allowed OpenHands prefixes")
		return
	}

	// Container lifecycle endpoints: /containers/{id} or /containers/{id}/{action}
	if strings.HasPrefix(normPath, "/containers/") {
		if segmentHasEncodedSlash(req) {
			p.deny(w, req, "encoded slash in container path")
			return
		}
		p.handleScopedContainerEndpoint(w, req, normPath)
		return
	}

	// Exec endpoints: /exec/{id}/json, /exec/{id}/start, /exec/{id}/resize
	if strings.HasPrefix(normPath, "/exec/") {
		if segmentHasEncodedSlash(req) {
			p.deny(w, req, "encoded slash in exec path")
			return
		}
		p.handleScopedExecEndpoint(w, req, normPath)
		return
	}

	// Volume endpoints: /volumes, /volumes/{name}
	if normPath == "/volumes" || strings.HasPrefix(normPath, "/volumes/") {
		if segmentHasEncodedSlash(req) {
			p.deny(w, req, "encoded slash in volume path")
			return
		}
		p.handleScopedVolumeEndpoint(w, req, normPath)
		return
	}

	p.deny(w, req, "operation denied by scoped access policy")
}

func (p *DockerProxy) handleScopedContainerList(w http.ResponseWriter, req *http.Request) {
	upReq, err := http.NewRequestWithContext(req.Context(), http.MethodGet, "http://docker"+req.URL.RequestURI(), nil)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, "grimsel-docker-proxy: failed to construct upstream request")
		return
	}
	resp, err := p.client.Do(upReq)
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream docker daemon unreachable")
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: failed to read container list")
		return
	}
	if resp.StatusCode != http.StatusOK {
		copyHeadersAndWrite(w, resp.Header, resp.StatusCode, body)
		return
	}

	var items []map[string]any
	if err := json.Unmarshal(body, &items); err != nil {
		copyHeadersAndWrite(w, resp.Header, resp.StatusCode, body)
		return
	}

	filtered := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if p.isScopedContainerSummary(item) {
			filtered = append(filtered, item)
		}
	}
	out, err := json.Marshal(filtered)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, "grimsel-docker-proxy: failed to marshal filtered container list")
		return
	}
	copyHeadersAndWrite(w, resp.Header, http.StatusOK, out)
}

// isScopedContainerSummary strictly requires a container name starting with TargetContainerPrefix
// and never grants scope purely on labels or to SelfContainerName.
func (p *DockerProxy) isScopedContainerSummary(item map[string]any) bool {
	if p.cfg.TargetContainerPrefix == "" {
		return false
	}
	names, ok := item["Names"].([]any)
	if !ok {
		return false
	}
	matched := false
	for _, n := range names {
		s, ok := n.(string)
		if !ok {
			continue
		}
		cleanName := strings.TrimPrefix(strings.TrimSpace(s), "/")
		if p.isProtectedSelfName(cleanName) {
			return false
		}
		if strings.HasPrefix(cleanName, p.cfg.TargetContainerPrefix) {
			matched = true
		}
	}
	return matched
}

func (p *DockerProxy) isProtectedSelfName(name string) bool {
	return p.cfg.SelfContainerName != "" && name == p.cfg.SelfContainerName
}

func (p *DockerProxy) matchesAllowedPullImage(ref string) bool {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return false
	}
	for _, prefix := range p.cfg.AllowedPullImagePrefixes {
		if prefix != "" && strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func (p *DockerProxy) handleScopedContainerEndpoint(w http.ResponseWriter, req *http.Request, normPath string) {
	parts := strings.Split(strings.TrimPrefix(normPath, "/"), "/")
	// /containers/{id}, /containers/{id}/{action}, or /containers/{id}/attach/ws
	if len(parts) < 2 || len(parts) > 4 {
		p.deny(w, req, "unsupported container endpoint")
		return
	}
	containerID := parts[1]
	action := ""
	if len(parts) == 3 {
		action = parts[2]
	} else if len(parts) == 4 {
		if parts[2] == "attach" && parts[3] == "ws" {
			action = "attach/ws"
		} else {
			p.deny(w, req, "unsupported container endpoint")
			return
		}
	}

	// Never allow prune or unknown container actions.
	if containerID == "prune" {
		p.deny(w, req, "containers/prune is forbidden")
		return
	}

	if !isAllowedContainerMethodAction(req.Method, action) {
		p.deny(w, req, fmt.Sprintf("container action %s %s is forbidden", req.Method, action))
		return
	}

	inScope, notFound, resolvedID, resolvedName, err := p.inspectContainerScope(req.Context(), containerID)
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream inspect failed")
		return
	}
	if !inScope {
		allowedMissingScoped := notFound && p.cfg.TargetContainerPrefix != "" && strings.HasPrefix(containerID, p.cfg.TargetContainerPrefix) && !p.isProtectedSelfName(containerID)
		allowedMissingTrackedDelete := notFound && req.Method == http.MethodDelete && action == "" && p.hasTrackedToken(containerID)
		if allowedMissingScoped || allowedMissingTrackedDelete {
			if req.Method == http.MethodDelete && action == "" {
				resp, respBody, rtErr := p.roundTripUpstreamBuffered(req, 1<<20)
				if rtErr != nil {
					if errors.Is(rtErr, context.Canceled) {
						return
					}
					writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream docker daemon unreachable")
					return
				}
				p.revokeTokensForContainer(containerID)
				p.logger.Printf("audit action=lifecycle method=DELETE path=%s target=%q status=%d", req.URL.Path, containerID, resp.StatusCode)
				copyHeadersAndWrite(w, resp.Header, resp.StatusCode, respBody)
				return
			}
			// Forward so Docker returns authentic 404 NotFound for missing scoped sandbox names.
			p.reverse.ServeHTTP(w, req)
			return
		}
		p.deny(w, req, "container outside scoped access policy")
		return
	}

	if action == "attach" || action == "attach/ws" {
		p.logger.Printf("audit action=lifecycle method=%s path=%s target=%q", req.Method, req.URL.Path, containerID)
		p.reverse.ServeHTTP(w, req)
		return
	}

	if req.Method == http.MethodDelete && action == "" {
		resp, respBody, rtErr := p.roundTripUpstreamBuffered(req, 1<<20)
		if rtErr != nil {
			if errors.Is(rtErr, context.Canceled) {
				return
			}
			p.logger.Printf("audit action=upstream_error method=%s path=%s err=%q", req.Method, req.URL.Path, rtErr.Error())
			writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream docker daemon unreachable")
			return
		}
		status := resp.StatusCode
		if (status >= 200 && status < 300) || status == http.StatusNotFound {
			p.revokeTokensForContainer(containerID, resolvedID, resolvedName)
		}
		p.logger.Printf("audit action=lifecycle method=DELETE path=%s target=%q status=%d", req.URL.Path, containerID, status)
		copyHeadersAndWrite(w, resp.Header, status, respBody)
		return
	}

	cw := &responseStatusRecorder{ResponseWriter: w}
	p.reverse.ServeHTTP(cw, req)
	status := cw.codeOr200()

	if req.Method != http.MethodGet || action == "logs" {
		p.logger.Printf("audit action=lifecycle method=%s path=%s target=%q status=%d", req.Method, req.URL.Path, containerID, status)
	}
}

func isAllowedContainerMethodAction(method, action string) bool {
	switch action {
	case "":
		return method == http.MethodDelete
	case "json", "logs", "stats", "top", "changes", "attach/ws":
		return method == http.MethodGet
	case "archive":
		return method == http.MethodGet || method == http.MethodHead || method == http.MethodPut
	case "start", "stop", "restart", "kill", "pause", "unpause", "wait", "attach", "resize":
		return method == http.MethodPost
	default:
		return false
	}
}

// inspectContainerScope inspects the target container via upstream Docker API so both
// name-based and 64-char hex ID-based requests are authorized strictly by TargetContainerPrefix.
func (p *DockerProxy) inspectContainerScope(ctx context.Context, idOrName string) (inScope bool, notFound bool, resolvedID string, resolvedName string, err error) {
	cleanID := path.Clean("/" + idOrName)
	cleanID = strings.TrimPrefix(cleanID, "/")
	if cleanID == "" || strings.Contains(cleanID, "/") {
		return false, false, "", "", nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+url.PathEscape(cleanID)+"/json", nil)
	if err != nil {
		return false, false, "", "", err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return false, false, "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return false, true, "", "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, false, "", "", nil
	}

	var inspect struct {
		ID   string `json:"Id"`
		Name string `json:"Name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&inspect); err != nil {
		return false, false, "", "", err
	}

	name := strings.TrimPrefix(strings.TrimSpace(inspect.Name), "/")
	id := strings.TrimSpace(inspect.ID)
	if p.isProtectedSelfName(name) {
		return false, false, id, name, nil
	}
	if p.cfg.TargetContainerPrefix != "" && strings.HasPrefix(name, p.cfg.TargetContainerPrefix) {
		return true, false, id, name, nil
	}
	return false, false, id, name, nil
}

func (p *DockerProxy) isContainerInScope(ctx context.Context, idOrName string) (bool, bool, error) {
	inScope, notFound, _, _, err := p.inspectContainerScope(ctx, idOrName)
	return inScope, notFound, err
}

func (p *DockerProxy) handleScopedExecEndpoint(w http.ResponseWriter, req *http.Request, normPath string) {
	parts := strings.Split(strings.TrimPrefix(normPath, "/"), "/")
	if len(parts) != 3 || parts[0] != "exec" {
		p.deny(w, req, "unsupported exec endpoint")
		return
	}
	execID, action := parts[1], parts[2]
	allowed := (action == "json" && req.Method == http.MethodGet) ||
		((action == "start" || action == "resize") && req.Method == http.MethodPost)
	if !allowed {
		p.deny(w, req, fmt.Sprintf("exec action %s %s is forbidden", req.Method, action))
		return
	}

	// Inspect the exec instance to determine which container it belongs to.
	inspectReq, err := http.NewRequestWithContext(req.Context(), http.MethodGet, "http://docker/exec/"+url.PathEscape(execID)+"/json", nil)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, "grimsel-docker-proxy: failed to construct exec inspect request")
		return
	}
	resp, err := p.client.Do(inspectReq)
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream exec inspect failed")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		p.deny(w, req, "exec instance not found or outside scope")
		return
	}
	if resp.StatusCode != http.StatusOK {
		p.deny(w, req, "exec instance outside scoped access policy")
		return
	}
	var execInfo struct {
		ContainerID string `json:"ContainerID"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&execInfo); err != nil || execInfo.ContainerID == "" {
		p.deny(w, req, "unable to verify exec container ownership")
		return
	}

	inScope, _, err := p.isContainerInScope(req.Context(), execInfo.ContainerID)
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream inspect failed")
		return
	}
	if !inScope {
		p.deny(w, req, "exec target container outside scoped access policy")
		return
	}

	// For /exec/{id}/start, call ReverseProxy directly (without wrapping ResponseWriter)
	// so Upgrade: tcp hijacking works seamlessly on all Go versions.
	p.logger.Printf("audit action=exec method=%s path=%s target=%q", req.Method, req.URL.Path, execInfo.ContainerID)
	p.reverse.ServeHTTP(w, req)
}

func (p *DockerProxy) handleScopedVolumeEndpoint(w http.ResponseWriter, req *http.Request, normPath string) {
	if normPath == "/volumes" && req.Method == http.MethodGet {
		p.handleScopedVolumeList(w, req)
		return
	}
	if normPath == "/volumes/prune" {
		p.deny(w, req, "volumes/prune is forbidden")
		return
	}

	parts := strings.Split(strings.TrimPrefix(normPath, "/"), "/")
	if len(parts) == 2 && parts[0] == "volumes" && (req.Method == http.MethodGet || req.Method == http.MethodDelete) {
		volName := parts[1]
		if !p.isAllowedVolumeName(volName) {
			p.deny(w, req, "volume outside scoped access policy")
			return
		}
		cw := &responseStatusRecorder{ResponseWriter: w}
		p.reverse.ServeHTTP(cw, req)
		if req.Method == http.MethodDelete {
			p.logger.Printf("audit action=volume_delete method=DELETE path=%s target=%q status=%d", req.URL.Path, volName, cw.codeOr200())
		}
		return
	}

	p.deny(w, req, "volume operation denied by scoped access policy")
}

func (p *DockerProxy) handleScopedVolumeList(w http.ResponseWriter, req *http.Request) {
	upReq, err := http.NewRequestWithContext(req.Context(), http.MethodGet, "http://docker"+req.URL.RequestURI(), nil)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, "grimsel-docker-proxy: failed to construct upstream request")
		return
	}
	resp, err := p.client.Do(upReq)
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: upstream docker daemon unreachable")
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, "grimsel-docker-proxy: failed to read volume list")
		return
	}
	if resp.StatusCode != http.StatusOK {
		copyHeadersAndWrite(w, resp.Header, resp.StatusCode, body)
		return
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		copyHeadersAndWrite(w, resp.Header, resp.StatusCode, body)
		return
	}
	if rawVols, ok := payload["Volumes"].([]any); ok {
		filtered := make([]any, 0, len(rawVols))
		for _, item := range rawVols {
			if vm, ok := item.(map[string]any); ok {
				if name, ok := vm["Name"].(string); ok && p.isAllowedVolumeName(name) {
					filtered = append(filtered, vm)
				}
			}
		}
		payload["Volumes"] = filtered
	}
	out, err := json.Marshal(payload)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, "grimsel-docker-proxy: failed to marshal filtered volume list")
		return
	}
	copyHeadersAndWrite(w, resp.Header, http.StatusOK, out)
}

func (p *DockerProxy) isAllowedVolumeName(name string) bool {
	return p.cfg.AllowedVolumePrefix != "" && strings.HasPrefix(name, p.cfg.AllowedVolumePrefix)
}

func (p *DockerProxy) roundTripUpstreamBuffered(req *http.Request, maxRespBytes int64) (*http.Response, []byte, error) {
	upReq := req.Clone(req.Context())
	upReq.RequestURI = ""
	upReq.URL.Scheme = "http"
	upReq.URL.Host = "docker"
	if upReq.Host == "" {
		upReq.Host = "docker"
	}
	for _, h := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		upReq.Header.Del(h)
	}

	resp, err := p.transport.RoundTrip(upReq)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	if err != nil {
		return nil, nil, err
	}
	return resp, body, nil
}

func copyHeadersAndWrite(w http.ResponseWriter, hdr http.Header, status int, body []byte) {
	dst := w.Header()
	for k, vals := range hdr {
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length", "Transfer-Encoding", "Connection":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	if status == http.StatusNoContent || status == http.StatusNotModified {
		w.WriteHeader(status)
		return
	}
	dst.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// responseStatusRecorder captures HTTP status codes while preserving Flusher and Unwrap (for Hijacker).
type responseStatusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *responseStatusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *responseStatusRecorder) Flush() {
	if fl, ok := r.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (r *responseStatusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (r *responseStatusRecorder) codeOr200() int {
	if r.status == 0 {
		return http.StatusOK
	}
	return r.status
}
