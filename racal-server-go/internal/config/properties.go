package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"racal-server-go/internal/logging"
	"racal-server-go/internal/protocol"
)

// rawProperties 是合并后的属性视图。所有来源先写入同一张表，最后只绑定一次，
// 因此低优先级来源里的非法值只要被更高优先级覆盖就不会报错。
type rawProperties struct {
	values map[string]string
}

func newRawProperties() *rawProperties {
	return &rawProperties{values: map[string]string{}}
}

func (r *rawProperties) set(key, value string) {
	if r == nil {
		return
	}
	r.values[canonicalKey(key)] = value
}

func (r *rawProperties) sortedKeys() []string {
	keys := make([]string, 0, len(r.values))
	for key := range r.values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Load 合并默认值、外部配置文件、环境变量和命令行参数。
//
// 整体优先级为：命令行 > 环境变量 > 外部配置 > 内置默认值。外部配置内部按
// Spring Boot 的位置与 profile 规则合并（默认目录组、显式位置、additional
// 位置三类的行为并不完全相同），所有来源先写入同一张属性表，最后只绑定一次。
func Load(args []string, environ []string) (*Config, error) {
	cli, err := parseCLI(args)
	if err != nil {
		return nil, err
	}
	env := environmentMap(environ)

	names := splitList(cli.valueOf("spring.config.name"))
	if len(names) == 0 {
		names = splitList(env["SPRING_CONFIG_NAME"])
	}
	if len(names) == 0 {
		names = []string{"application"}
	}

	goConfig := cli.valueOf("config")
	if goConfig == "" {
		goConfig = env["RACAL_CONFIG"]
	}
	jsonConfig := strings.EqualFold(filepath.Ext(goConfig), ".json")
	locations := cli.valueOf("spring.config.location")
	if locations == "" {
		if !jsonConfig {
			locations = goConfig
		}
	}
	if locations == "" {
		locations = env["SPRING_CONFIG_LOCATION"]
	}
	explicitLocations := locations != ""
	if !explicitLocations {
		// Spring Boot 默认还会加载 classpath，这里由内置默认值代替。
		// 默认的 file:./、file:./config/ 和 file:./config/*/ 属于同一个配置组。
		locations = "./,./config/,./config/*/"
	}
	additional := cli.valueOf("spring.config.additional-location")
	if additional == "" {
		additional = env["SPRING_CONFIG_ADDITIONAL_LOCATION"]
	}
	primaryLocations := splitLocations(locations)
	additionalLocations := splitLocations(additional)
	if jsonConfig {
		additionalLocations = append(additionalLocations, goConfig)
	} else if !explicitLocations {
		additionalLocations = append([]string{"optional:./config.json"}, additionalLocations...)
	}
	loadBundledConfig := !explicitLocations && containsFold(names, "application")
	for _, location := range append(append([]string{}, primaryLocations...), additionalLocations...) {
		switch strings.TrimPrefix(location, "optional:") {
		case "classpath:/", "classpath:":
			loadBundledConfig = loadBundledConfig || containsFold(names, "application")
		case "classpath:/application.yml", "classpath:application.yml":
			loadBundledConfig = true
		}
	}

	raw := newRawProperties()
	loader := &fileLoader{
		env:   env,
		names: names,
		cache: map[string]*configFile{},
	}
	// HSM_MASTER_KEY_* 在 Java 中是 application.yml 的占位符默认值，
	// 优先级低于外部配置文件；真正的环境属性映射是 HSM_MASTERKEYS_*。
	if loadBundledConfig {
		applyMasterKeyPlaceholderEnvironment(raw, env)
	}

	// 先扫描基础文档收集 spring.profiles.active，再统一应用。扫描不写入属性表，
	// 因此 profile 配置可以影响后续加载的文件，同时保持各位置的优先级。
	declaredProfile := ""
	value, err := loader.collectDeclaredProfiles(primaryLocations, explicitLocations)
	if err != nil {
		return nil, err
	}
	if value != "" {
		declaredProfile = value
	}
	value, err = loader.collectDeclaredProfiles(additionalLocations, true)
	if err != nil {
		return nil, err
	}
	if value != "" {
		declaredProfile = value
	}

	profiles := splitList(cli.valueOf("profile"))
	if len(profiles) == 0 {
		profiles = splitList(cli.valueOf("spring.profiles.active"))
	}
	if len(profiles) == 0 {
		value, _ := firstEnvironmentValue(env, "RACAL_PROFILE", "SPRING_PROFILES_ACTIVE")
		profiles = splitList(value)
	}
	if len(profiles) == 0 {
		profiles = splitList(declaredProfile)
	}
	loader.profiles = profiles

	applyLocation := func(location string, explicit bool) error {
		if err := loader.applyLocationDocuments(raw, []string{location}, explicit, profiles); err != nil {
			return err
		}
		for _, profile := range profiles {
			if err := loader.applyProfileFiles(raw, []string{location}, explicit, profile, profiles); err != nil {
				return err
			}
		}
		return nil
	}

	if explicitLocations {
		// spring.config.location 的每一项是独立的 Spring contributor：
		// 靠后的位置整体覆盖靠前的位置，包括其 profile 专用文件。
		for _, location := range primaryLocations {
			if err := applyLocation(location, true); err != nil {
				return nil, err
			}
		}
	} else {
		// 默认 ./、./config/ 和 ./config/*/ 属于同一个配置组：
		// on-profile 文档仍留在所属位置的优先级内，profile 专用文件则整体
		// 排在该组所有基础内容之后。
		for _, location := range primaryLocations {
			if err := loader.applyLocationDocuments(raw, []string{location}, false, profiles); err != nil {
				return nil, err
			}
		}
		for _, profile := range profiles {
			if err := loader.applyProfileFiles(raw, primaryLocations, false, profile, profiles); err != nil {
				return nil, err
			}
		}
	}
	// additional-location 的每一项也是独立 contributor，并高于默认/显式位置。
	for _, location := range additionalLocations {
		if err := applyLocation(location, true); err != nil {
			return nil, err
		}
	}

	if err := applyEnvironment(raw, env); err != nil {
		return nil, err
	}
	if err := applyCLI(raw, cli); err != nil {
		return nil, err
	}

	config := Default()
	if !loadBundledConfig {
		// Replacing Spring's default locations also removes the packaged YAML.
		config.Port = 1668
		clear(config.MasterKeys)
	}
	for _, key := range raw.sortedKeys() {
		value, err := resolvePlaceholders(raw.values[key], env)
		if err != nil {
			return nil, fmt.Errorf("property %q: %w", key, err)
		}
		if err := config.applyProperty(key, value); err != nil {
			return nil, fmt.Errorf("property %q: %w", key, err)
		}
	}
	config.ConfigFiles = loader.configFiles
	// 显式配置的日志级别优先于 dev profile 的默认 DEBUG。
	if loadBundledConfig && !config.Debug && !config.logLevelExplicit && containsFold(config.Profiles, "dev") {
		config.LogLevel = logging.LevelDebug
		config.Debug = true
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return config, nil
}

// cliOptions 保存 --key=value 形式的命令行属性。
type cliOptions struct {
	values map[string]string
}

func (o *cliOptions) valueOf(key string) string {
	if o == nil {
		return ""
	}
	return o.values[key]
}

func (o *cliOptions) has(key string) bool {
	if o == nil {
		return false
	}
	_, ok := o.values[key]
	return ok
}

func parseCLI(args []string) (*cliOptions, error) {
	options := &cliOptions{values: map[string]string{}}
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			continue
		}
		if !strings.HasPrefix(arg, "--") || arg == "--" {
			return nil, fmt.Errorf("unknown command line argument %q", arg)
		}
		body := strings.TrimPrefix(arg, "--")
		name, value, hasValue := strings.Cut(body, "=")
		if name == "" {
			return nil, fmt.Errorf("command line option is missing its name")
		}
		if !hasValue {
			// Spring 原生只接受 --key=value；这里额外兼容 --key value，便于本地调试。
			if index+1 < len(args) && !strings.HasPrefix(args[index+1], "--") {
				index++
				value = args[index]
			} else {
				value = "true"
			}
		}
		options.values[name] = value
	}
	return options, nil
}

func environmentMap(environ []string) map[string]string {
	env := make(map[string]string, len(environ))
	for _, entry := range environ {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		env[name] = value
	}
	return env
}

func splitList(value string) []string {
	var result []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func splitLocations(value string) []string {
	var result []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}

// canonicalKey 规范属性名，同时保留 map 键的大小写与连字符。
func canonicalKey(key string) string {
	key = strings.TrimSpace(key)
	normalized := strings.ToLower(strings.ReplaceAll(key, "-", ""))
	switch {
	case strings.HasPrefix(normalized, "hsm.masterkeys."):
		return "masterkeys." + strings.SplitN(key, ".", 3)[2]
	case strings.HasPrefix(normalized, "masterkeys."):
		return "masterkeys." + strings.SplitN(key, ".", 2)[1]
	case strings.HasPrefix(normalized, "netty.server.portmap."):
		return "server.portmap." + strings.SplitN(key, ".", 4)[3]
	case strings.HasPrefix(normalized, "server.portmap."):
		return "server.portmap." + strings.SplitN(key, ".", 3)[2]
	case strings.HasPrefix(normalized, "netty.server."):
		return strings.TrimPrefix(normalized, "netty.")
	case strings.HasPrefix(normalized, "hsm."):
		return "server." + strings.TrimPrefix(normalized, "hsm.")
	}
	switch normalized {
	case "server.portoverride":
		return "server.portmap.racal"
	case "spring.profiles.active":
		return "profile"
	case "logging.level.lds.racal", "logging.level.racal", "racal.log.level":
		return "logging.level"
	case "racal.log.format", "logging.racal.format":
		return "logging.format"
	case "netty.logging.snowflake.workerid", "racal.workerid", "snowflake.workerid":
		return "server.workerid"
	}
	return normalized
}

// applyProperty 将规范化后的属性绑定到 Config。
func (c *Config) applyProperty(key, value string) error {
	normalized := canonicalKey(key)
	switch normalized {
	case "server.host":
		c.Host = value
	case "server.port":
		port, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("server.port requires an integer")
		}
		c.Port = port
	case "server.enabled":
		enabled, err := parseBoolean(value)
		if err != nil {
			return err
		}
		c.Enabled = enabled
	case "server.workerthreads":
		threads, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("server.worker-threads requires an integer")
		}
		c.WorkerThreads = threads
	case "server.useepoll":
		useEpoll, err := parseBoolean(value)
		if err != nil {
			return err
		}
		c.UseEpoll = useEpoll
	case "server.backlog":
		backlog, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("server.backlog requires an integer")
		}
		c.Backlog = backlog
	case "server.reuseaddress":
		reuse, err := parseBoolean(value)
		if err != nil {
			return err
		}
		c.ReuseAddress = reuse
	case "server.tcpnodelay":
		noDelay, err := parseBoolean(value)
		if err != nil {
			return err
		}
		c.TCPNoDelay = noDelay
	case "server.frametimeout":
		duration, err := parseDuration(value)
		if err != nil {
			return err
		}
		c.FrameTimeout = duration
	case "server.headlength":
		length, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("server.head-length requires an integer")
		}
		c.HeadLength = length
	case "server.maxconnections":
		limit, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("server.max-connections requires an integer")
		}
		c.MaxConnections = limit
	case "server.writebufferhighbytes":
		size, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("server.write-buffer-high-bytes requires an integer")
		}
		c.WriteBufferHighBytes = size
	case "profile":
		c.Profiles = splitList(value)
	case "logging.level":
		if err := c.applyLogLevel(value); err != nil {
			return err
		}
	case "logging.format":
		c.LogFormat = strings.ToLower(strings.TrimSpace(value))
	case "server.workerid":
		worker, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return fmt.Errorf("server.worker-id requires an integer")
		}
		c.WorkerID = worker
	default:
		if strings.HasPrefix(normalized, "server.portmap.") {
			name := strings.TrimPrefix(normalized, "server.portmap.")
			if name == "" {
				return nil
			}
			port, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("server.port-map.%s requires an integer", name)
			}
			if c.PortMap == nil {
				c.PortMap = map[string]int{}
			}
			c.PortMap[name] = port
			return nil
		}
		if strings.HasPrefix(normalized, "masterkeys.") {
			keyType := strings.TrimPrefix(normalized, "masterkeys.")
			if keyType != "" {
				c.MasterKeys[keyType] = value
			}
		}
	}
	return nil
}

func (c *Config) applyLogLevel(value string) error {
	level, err := logging.ParseLevel(value)
	if err != nil {
		return protocol.NewConfigError(err.Error())
	}
	c.logLevelExplicit = true
	c.LogLevel = level
	c.Debug = level <= logging.LevelDebug
	return nil
}

// applyMasterKeyPlaceholderEnvironment 把 HSM_MASTER_KEY_* 作为内置
// application.yml 占位符的默认值，在加载外部配置文件之前应用。
func applyMasterKeyPlaceholderEnvironment(raw *rawProperties, env map[string]string) {
	for _, code := range RequiredMasterKeyTypes {
		if value, ok := env["HSM_MASTER_KEY_"+code]; ok {
			raw.set("hsm.master-keys."+code, value)
		}
	}
}

func firstEnvironmentValue(env map[string]string, names ...string) (string, bool) {
	for _, name := range names {
		if value, ok := env[name]; ok {
			return value, true
		}
	}
	return "", false
}

// applyEnvironment 兼容旧变量，RACAL_* 优先。
func applyEnvironment(raw *rawProperties, env map[string]string) error {
	setEnv := func(property string, names ...string) {
		if value, ok := firstEnvironmentValue(env, names...); ok {
			raw.set(property, value)
		}
	}

	// Go 侧别名先写入，规范 Spring 环境变量在后，保证规范拼写优先。
	setEnv("racal.log.format", "RACAL_LOG_FORMAT")
	setEnv("logging.level.lds.racal", "HSM_LOG_LEVEL")
	setEnv("server.worker-id", "HSM_WORKER_ID")

	setEnv("netty.server.host", "NETTY_SERVER_HOST")
	setEnv("netty.server.port", "NETTY_SERVER_PORT")
	setEnv("netty.server.enabled", "NETTY_SERVER_ENABLED")
	setEnv("netty.server.worker-threads", "NETTY_SERVER_WORKERTHREADS", "NETTY_SERVER_WORKER_THREADS")
	setEnv("netty.server.use-epoll", "NETTY_SERVER_USEEPOLL", "NETTY_SERVER_USE_EPOLL")
	setEnv("netty.server.backlog", "NETTY_SERVER_BACKLOG")
	setEnv("netty.server.reuse-address", "NETTY_SERVER_REUSEADDRESS", "NETTY_SERVER_REUSE_ADDRESS")
	setEnv("netty.server.tcp-no-delay", "NETTY_SERVER_TCPNODELAY", "NETTY_SERVER_TCP_NO_DELAY")
	setEnv("hsm.frame-timeout", "HSM_FRAMETIMEOUT", "HSM_FRAME_TIMEOUT")
	setEnv("hsm.head-length", "HSM_HEADLENGTH", "HSM_HEAD_LENGTH")
	setEnv("hsm.max-connections", "HSM_MAXCONNECTIONS", "HSM_MAX_CONNECTIONS")
	setEnv("hsm.write-buffer-high-bytes", "HSM_WRITEBUFFERHIGHBYTES", "HSM_WRITE_BUFFER_HIGH_BYTES")
	setEnv("logging.level", "RACAL_LOG_LEVEL", "LOGGING_LEVEL_LDS_RACAL", "LOGGING_LEVEL_RACAL")
	setEnv("netty.logging.snowflake.worker-id", "NETTY_LOGGING_SNOWFLAKE_WORKERID", "NETTY_LOGGING_SNOWFLAKE_WORKER_ID")

	for _, code := range RequiredMasterKeyTypes {
		// Spring converts environment map keys to lowercase. The Racal provider
		// looks up the literal type code, including uppercase 00A.
		setEnv("hsm.master-keys."+strings.ToLower(code), "HSM_MASTERKEYS_"+code, "HSM_MASTER_KEYS_"+code)
	}

	// 通配端口映射：规范拼写 NETTY_SERVER_PORTMAP_<NAME> 优先于
	// NETTY_SERVER_PORT_MAP_<NAME>。
	for name, value := range env {
		if strings.HasPrefix(name, "NETTY_SERVER_PORTMAP_") {
			listener := strings.ToLower(strings.TrimPrefix(name, "NETTY_SERVER_PORTMAP_"))
			if listener != "" {
				raw.set("netty.server.port-map."+listener, value)
			}
		}
	}
	for name, value := range env {
		if strings.HasPrefix(name, "NETTY_SERVER_PORT_MAP_") {
			listener := strings.ToLower(strings.TrimPrefix(name, "NETTY_SERVER_PORT_MAP_"))
			if listener != "" {
				if _, exists := env["NETTY_SERVER_PORTMAP_"+strings.ToUpper(listener)]; !exists {
					raw.set("netty.server.port-map."+listener, value)
				}
			}
		}
	}

	setEnv("profile", "RACAL_PROFILE", "SPRING_PROFILES_ACTIVE")
	setEnv("server.host", "RACAL_HOST")
	setEnv("server.port", "RACAL_PORT")
	setEnv("server.port-map.racal", "RACAL_PORT_OVERRIDE")
	setEnv("server.enabled", "RACAL_ENABLED")
	setEnv("server.backlog", "RACAL_BACKLOG")
	setEnv("server.reuse-address", "RACAL_REUSE_ADDRESS")
	setEnv("server.tcp-no-delay", "RACAL_TCP_NO_DELAY")
	setEnv("server.frame-timeout", "RACAL_FRAME_TIMEOUT")
	setEnv("server.head-length", "RACAL_HEAD_LENGTH")
	setEnv("server.max-connections", "RACAL_MAX_CONNECTIONS")
	setEnv("server.write-buffer-high-bytes", "RACAL_WRITE_BUFFER_HIGH_BYTES")
	setEnv("server.worker-id", "RACAL_WORKER_ID")
	for _, code := range RequiredMasterKeyTypes {
		setEnv("master-keys."+code, "RACAL_MASTER_KEY_"+code)
	}
	return nil
}

// applyCLI keeps older spellings as inputs and applies Go flags last.
func applyCLI(raw *rawProperties, cli *cliOptions) error {
	hostSet := cli.has("host") || cli.has("server.host") || cli.has("netty.server.host")
	portSet := cli.has("port") || cli.has("server.port") || cli.has("netty.server.port")
	if value := cli.valueOf("listen"); value != "" && !(hostSet && portSet) {
		host, port, err := net.SplitHostPort(value)
		if err != nil {
			return fmt.Errorf("--listen requires HOST:PORT")
		}
		raw.set("server.host", host)
		raw.set("server.port", port)
	}
	if value := cli.valueOf("timeout"); value != "" && !cli.has("frame-timeout") && !cli.has("server.frame-timeout") && !cli.has("hsm.frame-timeout") {
		seconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return fmt.Errorf("--timeout requires an integer number of seconds")
		}
		raw.set("server.frame-timeout", strconv.FormatInt(seconds, 10)+"s")
	}

	for key, value := range cli.values {
		if strings.HasPrefix(key, "netty.") || strings.HasPrefix(key, "hsm.") || strings.HasPrefix(key, "spring.") ||
			strings.HasPrefix(key, "logging.level.") || strings.HasPrefix(key, "racal.log.") {
			raw.set(key, value)
		}
	}
	for key, value := range cli.values {
		if strings.HasPrefix(key, "server.") || strings.HasPrefix(key, "master-keys.") {
			raw.set(key, value)
		}
	}
	for _, name := range []string{"host", "port", "enabled", "backlog", "reuse-address", "tcp-no-delay",
		"frame-timeout", "head-length", "max-connections", "write-buffer-high-bytes", "worker-id"} {
		if cli.has(name) {
			raw.set("server."+name, cli.valueOf(name))
		}
	}
	if cli.has("port-override") {
		raw.set("server.port-map.racal", cli.valueOf("port-override"))
	}
	for _, name := range []string{"format", "level"} {
		if cli.has("log-" + name) {
			raw.set("logging."+name, cli.valueOf("log-"+name))
		}
	}
	if cli.has("profile") {
		raw.set("profile", cli.valueOf("profile"))
	}
	return nil
}

// configDocument 是 YAML 多文档或单个 properties 文件中的一段配置。
type configDocument struct {
	onProfile  string
	properties map[string]string
}

type configFile struct {
	path      string
	documents []configDocument
}

// fileLoader 按 Spring Boot 的顺序加载外部 application 文件。
type fileLoader struct {
	env         map[string]string
	names       []string
	profiles    []string
	cache       map[string]*configFile
	missing     map[string]bool
	configFiles []string
}

func (l *fileLoader) readFile(path string) (*configFile, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if file, ok := l.cache[absolute]; ok {
		return file, nil
	}
	if l.missing[absolute] {
		return nil, nil
	}
	info, err := os.Stat(absolute)
	if err != nil || info.IsDir() {
		if l.missing == nil {
			l.missing = map[string]bool{}
		}
		l.missing[absolute] = true
		return nil, nil
	}
	data, err := os.ReadFile(absolute)
	if err != nil {
		return nil, fmt.Errorf("cannot read config file %q: %w", path, err)
	}

	var documents []configDocument
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		var properties map[string]string
		properties, err = parseJSONProperties(data)
		documents = []configDocument{{properties: properties}}
	case ".yml", ".yaml":
		documents, err = parseYAMLDocuments(data)
	case ".properties":
		var properties map[string]string
		properties, err = parseProperties(data)
		documents = []configDocument{{properties: properties}}
	default:
		return nil, fmt.Errorf("unsupported config file type %q", path)
	}
	if err != nil {
		// 不回显文件内容，避免把主密钥等敏感值写进错误输出。
		return nil, fmt.Errorf("invalid config file %q", path)
	}
	file := &configFile{path: absolute, documents: documents}
	l.cache[absolute] = file
	l.configFiles = append(l.configFiles, absolute)
	return file, nil
}

func parseJSONProperties(data []byte) (map[string]string, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil || object == nil {
		return nil, fmt.Errorf("configuration must be a JSON object")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("expected a single JSON object")
	}
	properties := make(map[string]string)
	if err := flattenJSONObject(properties, "", object); err != nil {
		return nil, err
	}
	return properties, nil
}

func flattenJSONObject(properties map[string]string, prefix string, object map[string]any) error {
	for key, value := range object {
		path := prefix + key
		switch value := value.(type) {
		case map[string]any:
			if err := flattenJSONObject(properties, path+".", value); err != nil {
				return err
			}
		case string, bool, json.Number:
			key := canonicalKey(path)
			if _, exists := properties[key]; exists {
				return fmt.Errorf("duplicate configuration property")
			}
			properties[key] = fmt.Sprint(value)
		default:
			return fmt.Errorf("configuration values must be objects or scalars")
		}
	}
	return nil
}

func (l *fileLoader) basePaths(location string, explicit bool) ([]string, error) {
	optional := false
	location = strings.TrimSpace(location)
	if strings.HasPrefix(location, "optional:") {
		optional = true
		location = strings.TrimPrefix(location, "optional:")
	}
	if strings.HasPrefix(location, "classpath:") {
		// 内置默认值已经覆盖 classpath 场景。
		return nil, nil
	}
	if strings.HasPrefix(location, "file:") {
		location = strings.TrimPrefix(location, "file:")
	}
	if location == "" {
		return nil, nil
	}

	if strings.ContainsAny(location, "*?[") {
		matches, err := filepath.Glob(location)
		if err != nil {
			return nil, fmt.Errorf("invalid config location pattern %q", location)
		}
		var paths []string
		for _, match := range matches {
			info, err := os.Stat(match)
			if err != nil || !info.IsDir() {
				continue
			}
			paths = append(paths, l.directoryPaths(match)...)
		}
		return paths, nil
	}

	info, err := os.Stat(location)
	if err != nil {
		if optional || !explicit {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot read config location %q: %w", location, err)
	}
	if !info.IsDir() {
		return []string{location}, nil
	}
	if _, err := os.ReadDir(location); err != nil {
		if optional {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot read config directory %q: %w", location, err)
	}
	return l.directoryPaths(location), nil
}

func (l *fileLoader) directoryPaths(directory string) []string {
	var paths []string
	for _, name := range l.names {
		for _, extension := range []string{".yml", ".yaml", ".properties"} {
			paths = append(paths, filepath.Join(directory, name+extension))
		}
	}
	return paths
}

func profileVariant(path, profile string) string {
	extension := filepath.Ext(path)
	if extension == "" {
		return ""
	}
	return strings.TrimSuffix(path, extension) + "-" + profile + extension
}

func (l *fileLoader) eachBasePath(locations []string, explicit bool, visit func(path string) error) error {
	for _, location := range locations {
		paths, err := l.basePaths(location, explicit)
		if err != nil {
			return err
		}
		for _, path := range paths {
			if err := visit(path); err != nil {
				return err
			}
		}
	}
	return nil
}

// collectDeclaredProfiles 只读取基础文档中的 spring.profiles.active，不应用任何值。
func (l *fileLoader) collectDeclaredProfiles(locations []string, explicit bool) (string, error) {
	declared := ""
	err := l.eachBasePath(locations, explicit, func(path string) error {
		file, err := l.readFile(path)
		if err != nil || file == nil {
			return err
		}
		for _, document := range file.documents {
			if document.onProfile != "" {
				continue
			}
			value, ok := propertyText(document.properties, "profile")
			if !ok {
				value, ok = propertyText(document.properties, "spring.profiles.active")
			}
			if ok {
				if resolved, err := resolvePlaceholders(value, l.env); err == nil {
					declared = resolved
				}
			}
		}
		return nil
	})
	return declared, err
}

func (l *fileLoader) applyLocationDocuments(raw *rawProperties, locations []string, explicit bool,
	profiles []string) error {
	return l.eachBasePath(locations, explicit, func(path string) error {
		file, err := l.readFile(path)
		if err != nil || file == nil {
			return err
		}
		for _, document := range file.documents {
			if document.onProfile != "" && !profileMatches(document.onProfile, profiles) {
				continue
			}
			if err := l.applyDocument(raw, file.path, document); err != nil {
				return err
			}
		}
		return nil
	})
}

func (l *fileLoader) applyProfileFiles(raw *rawProperties, locations []string, explicit bool,
	profile string, profiles []string) error {
	return l.eachBasePath(locations, explicit, func(path string) error {
		profilePath := profileVariant(path, profile)
		if profilePath == "" {
			return nil
		}
		profileFile, err := l.readFile(profilePath)
		if err != nil || profileFile == nil {
			return err
		}
		for _, document := range profileFile.documents {
			if document.onProfile != "" && !profileMatches(document.onProfile, profiles) {
				continue
			}
			if err := l.applyDocument(raw, profileFile.path, document); err != nil {
				return err
			}
		}
		return nil
	})
}

// profileMatches 支持 Spring 的逗号分隔 profile 表达式和 ! 前缀否定。
func profileMatches(expression string, active []string) bool {
	parts := splitList(expression)
	if len(parts) == 0 {
		return true
	}
	hasPositive := false
	for _, part := range parts {
		if strings.HasPrefix(part, "!") {
			if containsFold(active, strings.TrimPrefix(part, "!")) {
				return false
			}
			continue
		}
		hasPositive = true
		if containsFold(active, part) {
			return true
		}
	}
	return !hasPositive
}

func (l *fileLoader) applyDocument(raw *rawProperties, _ string, document configDocument) error {
	if value, ok := propertyText(document.properties, "spring.profiles.active"); ok {
		document.properties["spring.profiles.active"] = value
	}
	keys := make([]string, 0, len(document.properties))
	for key := range document.properties {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		// 占位符延迟到最终绑定阶段解析：被更高优先级覆盖的值不会触发解析错误。
		raw.set(key, document.properties[key])
	}
	return nil
}

// parseYAMLDocuments 把多文档 YAML 展平成 Spring 风格的属性名。
func parseYAMLDocuments(data []byte) ([]configDocument, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var documents []configDocument
	for {
		var node yaml.Node
		if err := decoder.Decode(&node); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if len(node.Content) == 0 {
			continue
		}
		properties := map[string]string{}
		if err := flattenYAML("", node.Content[0], properties, map[*yaml.Node]bool{}, 0); err != nil {
			return nil, err
		}
		onProfile, _ := propertyText(properties, "spring.config.activate.on-profile")
		deleteProperty(properties, "spring.config.activate.on-profile")
		documents = append(documents, configDocument{onProfile: onProfile, properties: properties})
	}
	return documents, nil
}

// propertyText 读取字符串属性，兼容 YAML 列表展平后的 name[0] 形式。
func propertyText(properties map[string]string, name string) (string, bool) {
	if value, ok := properties[name]; ok {
		return value, true
	}
	prefix := name + "["
	var keys []string
	for key := range properties {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return "", false
	}
	sort.Strings(keys)
	values := make([]string, 0, len(keys))
	for _, key := range keys {
		values = append(values, properties[key])
	}
	return strings.Join(values, ","), true
}

func deleteProperty(properties map[string]string, name string) {
	delete(properties, name)
	prefix := name + "["
	for key := range properties {
		if strings.HasPrefix(key, prefix) {
			delete(properties, key)
		}
	}
}

func flattenYAML(prefix string, node *yaml.Node, out map[string]string, stack map[*yaml.Node]bool, depth int) error {
	if depth > 100 {
		return fmt.Errorf("YAML nesting is too deep")
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			return nil
		}
		return flattenYAML(prefix, node.Content[0], out, stack, depth+1)
	case yaml.MappingNode, yaml.SequenceNode:
		if stack[node] {
			return fmt.Errorf("cyclic YAML alias")
		}
		stack[node] = true
		defer delete(stack, node)
		if node.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(node.Content); index += 2 {
				key := node.Content[index].Value
				child := node.Content[index+1]
				full := key
				if prefix != "" {
					full = prefix + "." + key
				}
				if err := flattenYAML(full, child, out, stack, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		for index, child := range node.Content {
			full := fmt.Sprintf("%s[%d]", prefix, index)
			if err := flattenYAML(full, child, out, stack, depth+1); err != nil {
				return err
			}
		}
		return nil
	case yaml.ScalarNode:
		if prefix == "" {
			return nil
		}
		if node.Tag == "!!null" {
			out[prefix] = ""
		} else {
			out[prefix] = node.Value
		}
		return nil
	case yaml.AliasNode:
		if node.Alias == nil {
			return fmt.Errorf("invalid YAML alias")
		}
		if stack[node.Alias] {
			return fmt.Errorf("cyclic YAML alias")
		}
		return flattenYAML(prefix, node.Alias, out, stack, depth+1)
	default:
		return fmt.Errorf("unsupported YAML node")
	}
}

// parseProperties 解析简单的 key=value 或 key: value properties 文件。
func parseProperties(data []byte) (map[string]string, error) {
	out := map[string]string{}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
			continue
		}
		index := strings.IndexAny(trimmed, "=:")
		if index < 0 {
			return nil, fmt.Errorf("property lines must use key=value")
		}
		key := strings.TrimSpace(trimmed[:index])
		value := strings.TrimSpace(trimmed[index+1:])
		if key == "" {
			return nil, fmt.Errorf("property key must not be empty")
		}
		out[key] = value
	}
	return out, nil
}

var placeholderPattern = regexp.MustCompile(`\$\{([^}:]+)(?::([^}]*))?\}`)

// resolvePlaceholders 解析 Spring 的 ${NAME:default} 语法。
func resolvePlaceholders(value string, env map[string]string) (string, error) {
	for iteration := 0; iteration < 10; iteration++ {
		if !strings.Contains(value, "${") {
			return value, nil
		}
		changed := false
		var unresolved string
		value = placeholderPattern.ReplaceAllStringFunc(value, func(match string) string {
			parts := placeholderPattern.FindStringSubmatch(match)
			name := parts[1]
			if envValue, ok := env[name]; ok {
				changed = true
				return envValue
			}
			if len(parts[2]) > 0 || strings.Contains(match, ":") {
				changed = true
				return parts[2]
			}
			unresolved = name
			return match
		})
		if unresolved != "" {
			return "", fmt.Errorf("unresolved placeholder %q", unresolved)
		}
		if !changed {
			return value, nil
		}
	}
	return "", fmt.Errorf("placeholder nesting is too deep")
}
