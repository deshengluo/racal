package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"racal-server-go/internal/logging"
)

func TestDefaultsMatchJava(t *testing.T) {
	cfg := Default()
	if cfg.Host != "0.0.0.0" || cfg.Port != 10081 || !cfg.Enabled {
		t.Fatalf("unexpected listener defaults: %+v", cfg)
	}
	if cfg.WorkerThreads != 0 || !cfg.UseEpoll || cfg.Backlog != 1024 ||
		!cfg.ReuseAddress || !cfg.TCPNoDelay {
		t.Fatalf("unexpected Netty listener defaults: %+v", cfg)
	}
	if cfg.FrameTimeout != 60*time.Second || cfg.HeadLength != 0 ||
		cfg.MaxConnections != 4096 || cfg.WriteBufferHighBytes != 65536 {
		t.Fatalf("unexpected hsm defaults: %+v", cfg)
	}
	if cfg.WorkerID != 2 {
		t.Fatalf("unexpected snowflake worker id: %d", cfg.WorkerID)
	}
	for key, value := range DefaultMasterKeys {
		if cfg.MasterKeys[key] != value {
			t.Fatalf("master key %s mismatch", key)
		}
	}
}

func TestValidateAndMasterKeys(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Keys.KeyByType("000"); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Keys.KeyByType("00B"); err == nil {
		t.Fatal("不支持的主密钥类型应返回业务错误")
	}

	missing := Default()
	delete(missing.MasterKeys, "003")
	if err := missing.Validate(); err == nil {
		t.Fatal("缺少主密钥应失败")
	}

	short := Default()
	short.MasterKeys["000"] = "0011"
	if err := short.Validate(); err == nil {
		t.Fatal("过短主密钥应失败")
	}

	nonHex := Default()
	nonHex.MasterKeys["001"] = strings.Repeat("z", 32)
	if err := nonHex.Validate(); err == nil {
		t.Fatal("非十六进制主密钥应失败")
	}

	outOfRange := Default()
	outOfRange.HeadLength = MaxHeadLength + 1
	if err := outOfRange.Validate(); err == nil {
		t.Fatal("超范围 head-length 应失败")
	}
}

func TestDurationParsingMatchesSpringRules(t *testing.T) {
	cases := map[string]time.Duration{
		"60":      60 * time.Millisecond,
		"60s":     60 * time.Second,
		"800ms":   800 * time.Millisecond,
		"1m":      time.Minute,
		"1h":      time.Hour,
		"1d":      24 * time.Hour,
		"PT60S":   60 * time.Second,
		"PT1M30S": 90 * time.Second,
		"P1D":     24 * time.Hour,
	}
	for text, expected := range cases {
		got, err := parseDuration(text)
		if err != nil || got != expected {
			t.Fatalf("%q: got %s, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "abc", "1x", "PT"} {
		if _, err := parseDuration(text); err == nil {
			t.Fatalf("%q 应被拒绝", text)
		}
	}
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "application.yml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPrecedenceDefaultFileEnvironmentCLI(t *testing.T) {
	path := writeConfig(t, `
netty:
  server:
    host: 10.0.0.1
    port: 1111
hsm:
  frame-timeout: 5s
  head-length: 2
  max-connections: 10
  master-keys:
    "000": 11111111111111111111111111111111
`)

	cfg, err := Load([]string{"--spring.config.additional-location=" + path}, []string{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "10.0.0.1" || cfg.Port != 1111 || cfg.FrameTimeout != 5*time.Second ||
		cfg.HeadLength != 2 || cfg.MaxConnections != 10 {
		t.Fatalf("file values not applied: %+v", cfg)
	}
	if cfg.MasterKeys["000"] != "11111111111111111111111111111111" {
		t.Fatalf("file master key not applied: %s", cfg.MasterKeys["000"])
	}
	if len(cfg.ConfigFiles) != 1 {
		t.Fatalf("unexpected config files: %v", cfg.ConfigFiles)
	}

	env := []string{
		"NETTY_SERVER_HOST=10.0.0.2",
		"NETTY_SERVER_PORT=2222",
		"HSM_FRAME_TIMEOUT=7s",
		"HSM_MAX_CONNECTIONS=20",
	}
	cfg, err = Load([]string{"--spring.config.additional-location=" + path}, env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "10.0.0.2" || cfg.Port != 2222 || cfg.FrameTimeout != 7*time.Second ||
		cfg.MaxConnections != 20 {
		t.Fatalf("environment values not applied: %+v", cfg)
	}

	cfg, err = Load([]string{
		"--spring.config.additional-location=" + path,
		"--netty.server.host=10.0.0.3",
		"--netty.server.port=3333",
		"--hsm.frame-timeout=9s",
		"--hsm.max-connections=30",
	}, env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "10.0.0.3" || cfg.Port != 3333 || cfg.FrameTimeout != 9*time.Second ||
		cfg.MaxConnections != 30 {
		t.Fatalf("CLI values not applied: %+v", cfg)
	}
}

func TestMasterKeyPrecedenceMatchesSpring(t *testing.T) {
	path := writeConfig(t, `
hsm:
  master-keys:
    "000": aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
`)

	// HSM_MASTER_KEY_000 只是 application.yml 占位符默认值，外部文件优先。
	cfg, err := Load([]string{"--spring.config.additional-location=" + path},
		[]string{"HSM_MASTER_KEY_000=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MasterKeys["000"] != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("外部配置应覆盖 HSM_MASTER_KEY_000: %s", cfg.MasterKeys["000"])
	}

	// HSM_MASTER_KEYS_000 / HSM_MASTERKEYS_000 是真正的环境属性，优先于外部文件。
	cfg, err = Load([]string{"--spring.config.additional-location=" + path},
		[]string{"HSM_MASTER_KEYS_000=cccccccccccccccccccccccccccccccc"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MasterKeys["000"] != "cccccccccccccccccccccccccccccccc" {
		t.Fatalf("HSM_MASTER_KEYS_000 应覆盖外部配置: %s", cfg.MasterKeys["000"])
	}

	// 没有外部文件时，HSM_MASTER_KEY_000 覆盖内置默认值。
	cfg, err = Load(nil, []string{"HSM_MASTER_KEY_000=dddddddddddddddddddddddddddddddd"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MasterKeys["000"] != "dddddddddddddddddddddddddddddddd" {
		t.Fatalf("HSM_MASTER_KEY_000 应覆盖内置默认值: %s", cfg.MasterKeys["000"])
	}
}

func TestMasterKeyEnvironmentPlaceholder(t *testing.T) {
	path := writeConfig(t, `
hsm:
  master-keys:
    "000": ${TEST_RACAL_KEY:22222222222222222222222222222222}
`)
	cfg, err := Load([]string{"--spring.config.additional-location=" + path},
		[]string{"TEST_RACAL_KEY=33333333333333333333333333333333"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MasterKeys["000"] != "33333333333333333333333333333333" {
		t.Fatalf("placeholder not resolved: %s", cfg.MasterKeys["000"])
	}
}

func TestProfileEnablesDebugAndLogLevelWins(t *testing.T) {
	path := writeConfig(t, `
logging:
  level:
    lds.racal: INFO
`)
	cfg, err := Load([]string{
		"--spring.config.additional-location=" + path,
		"--spring.profiles.active=dev",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Debug {
		t.Fatal("显式 INFO 不应被 dev profile 覆盖为 DEBUG")
	}

	cfg, err = Load([]string{
		"--spring.config.additional-location=" + path,
		"--spring.profiles.active=dev",
		"--logging.level.lds.racal=DEBUG",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Debug {
		t.Fatal("显式 DEBUG 应生效")
	}
}

func TestAliases(t *testing.T) {
	cfg, err := Load([]string{
		"--listen=127.0.0.1:19081",
		"--timeout=3",
		"--head-length=4",
		"--max-connections=2",
		"--log-format=text",
		"--log-level=debug",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "127.0.0.1" || cfg.Port != 19081 || cfg.FrameTimeout != 3*time.Second ||
		cfg.HeadLength != 4 || cfg.MaxConnections != 2 || cfg.LogFormat != "text" || !cfg.Debug {
		t.Fatalf("aliases not applied: %+v", cfg)
	}
}

func writeNamed(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNettyListenerPropertiesMatchJava(t *testing.T) {
	cfg, err := Load([]string{
		"--netty.server.port-map.racal=0",
		"--netty.server.worker-threads=4",
		"--netty.server.use-epoll=false",
		"--netty.server.backlog=128",
		"--netty.server.reuse-address=false",
		"--netty.server.tcp-no-delay=false",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if port, ok := cfg.PortMap["racal"]; !ok || port != 0 {
		t.Fatalf("port-map not applied: %+v", cfg.PortMap)
	}
	if cfg.ListenerPort("racal") != 0 {
		t.Fatalf("port-map must override base port: %d", cfg.ListenerPort("racal"))
	}
	if cfg.WorkerThreads != 4 || cfg.UseEpoll || cfg.Backlog != 128 ||
		cfg.ReuseAddress || cfg.TCPNoDelay {
		t.Fatalf("listener options not applied: %+v", cfg)
	}

	cfg, err = Load([]string{"--netty.server.port=10081"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenerPort("racal") != 10081 {
		t.Fatalf("base port not used without port-map: %d", cfg.ListenerPort("racal"))
	}

	if _, err := Load([]string{"--netty.server.port-map.racal=70000"}, nil); err == nil {
		t.Fatal("out-of-range port-map value should fail")
	}
	if _, err := Load([]string{"--netty.server.backlog=-1"}, nil); err == nil {
		t.Fatal("negative backlog should fail")
	}
	if _, err := Load([]string{"--netty.server.worker-threads=-1"}, nil); err == nil {
		t.Fatal("negative worker-threads should fail")
	}
}

func TestPortMapAndSnowflakeEnvironmentSpellings(t *testing.T) {
	// 规范 Spring 拼写（去掉连字符）优先于 Go 风格的下划线别名。
	cfg, err := Load([]string{
		"--netty.server.port=10081",
	}, []string{
		"NETTY_SERVER_PORTMAP_RACAL=0",
		"NETTY_SERVER_PORT_MAP_RACAL=3333",
		"HSM_FRAMETIMEOUT=5s",
		"HSM_FRAME_TIMEOUT=9s",
		"NETTY_LOGGING_SNOWFLAKE_WORKERID=7",
		"NETTY_LOGGING_SNOWFLAKE_WORKER_ID=8",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenerPort("racal") != 0 {
		t.Fatalf("canonical PORTMAP spelling should win: %d", cfg.ListenerPort("racal"))
	}
	if cfg.FrameTimeout != 5*time.Second {
		t.Fatalf("canonical FRAMETIMEOUT spelling should win: %s", cfg.FrameTimeout)
	}
	if cfg.WorkerID != 7 {
		t.Fatalf("canonical snowflake spelling should win: %d", cfg.WorkerID)
	}

	cfg, err = Load(nil, []string{"NETTY_LOGGING_SNOWFLAKE_WORKERID=1023"})
	if err != nil || cfg.WorkerID != 1023 {
		t.Fatalf("valid snowflake worker id: %v %d", err, cfg.WorkerID)
	}
	if _, err := Load(nil, []string{"NETTY_LOGGING_SNOWFLAKE_WORKERID=1024"}); err == nil {
		t.Fatal("out-of-range snowflake worker id should fail")
	}
	if _, err := Load(nil, []string{"NETTY_LOGGING_SNOWFLAKE_WORKERID=abc"}); err == nil {
		t.Fatal("malformed snowflake worker id should fail")
	}

	cfg, err = Load(nil, []string{
		"NETTY_LOGGING_SNOWFLAKE_WORKERID=5",
		"HSM_WORKER_ID=6",
		"RACAL_WORKER_ID=9",
	})
	if err != nil || cfg.WorkerID != 9 {
		t.Fatalf("RACAL_WORKER_ID should win: err=%v workerID=%d", err, cfg.WorkerID)
	}
	cfg, err = Load([]string{"--worker-id=11"}, []string{"RACAL_WORKER_ID=9"})
	if err != nil || cfg.WorkerID != 11 {
		t.Fatalf("--worker-id should win over env: err=%v workerID=%d", err, cfg.WorkerID)
	}
}

func TestMalformedOverriddenValueDoesNotFailEarly(t *testing.T) {
	path := writeConfig(t, `
hsm:
  frame-timeout: not-a-duration
  max-connections: not-a-number
netty:
  server:
    port: not-a-port
`)

	cfg, err := Load([]string{
		"--spring.config.additional-location=" + path,
		"--hsm.frame-timeout=5s",
		"--netty.server.port=1234",
	}, []string{"HSM_MAXCONNECTIONS=10"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FrameTimeout != 5*time.Second || cfg.Port != 1234 || cfg.MaxConnections != 10 {
		t.Fatalf("higher-precedence values not applied: %+v", cfg)
	}
}

func TestYAMLMultiDocumentAndProfileActivation(t *testing.T) {
	path := writeConfig(t, `
netty:
  server:
    port: 1111
---
spring:
  config:
    activate:
      on-profile: dev
netty:
  server:
    port: 2222
`)

	cfg, err := Load([]string{"--spring.config.additional-location=" + path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 1111 {
		t.Fatalf("on-profile document should be inactive: %d", cfg.Port)
	}

	cfg, err = Load([]string{
		"--spring.config.additional-location=" + path,
		"--spring.profiles.active=dev",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 2222 {
		t.Fatalf("on-profile document should be active: %d", cfg.Port)
	}

	cfg, err = Load([]string{
		"--spring.config.additional-location=" + path,
		"--spring.profiles.active=prod",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 1111 {
		t.Fatalf("on-profile document should stay inactive: %d", cfg.Port)
	}
}

func TestProfileDeclaredInBaseConfigLoadsProfileFile(t *testing.T) {
	dir := t.TempDir()
	writeNamed(t, dir, "application.yml", `
spring:
  profiles:
    active: dev
netty:
  server:
    port: 1111
`)
	writeNamed(t, dir, "application-dev.yml", `
netty:
  server:
    port: 2222
`)

	cfg, err := Load([]string{"--spring.config.additional-location=" + dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 2222 || !containsFold(cfg.Profiles, "dev") {
		t.Fatalf("profile declared in base config not applied: %+v", cfg)
	}
}

func TestProfileConfigLocationPrecedence(t *testing.T) {
	low := t.TempDir()
	high := t.TempDir()
	writeNamed(t, low, "application.yml", "netty:\n  server:\n    port: 1111\n")
	writeNamed(t, low, "application-dev.yml", "netty:\n  server:\n    port: 2221\n")
	writeNamed(t, high, "application.yml", "netty:\n  server:\n    port: 2222\n")

	cfg, err := Load([]string{
		"--spring.config.location=classpath:/," + low + "," + high,
		"--spring.profiles.active=dev",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// spring.config.location 的每一项是独立 contributor，靠后的位置整体优先，
	// 包括其基础文件覆盖靠前位置的 profile 专用文件。
	if cfg.Port != 2222 {
		t.Fatalf("higher explicit location should override lower profile file: %d", cfg.Port)
	}

	writeNamed(t, high, "application-dev.yml", "netty:\n  server:\n    port: 3333\n")
	cfg, err = Load([]string{
		"--spring.config.location=classpath:/," + low + "," + high,
		"--spring.profiles.active=dev",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 3333 {
		t.Fatalf("later location should win within explicit profile files: %d", cfg.Port)
	}
}

func TestDefaultConfigDirectoryProfilePrecedence(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeNamed(t, dir, "application-dev.yml", "netty:\n  server:\n    port: 2221\n")
	writeNamed(t, filepath.Join(dir, "config"), "application.yml", "netty:\n  server:\n    port: 2222\n")

	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(previous) }()

	cfg, err := Load([]string{"--spring.profiles.active=dev"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 默认 ./ 与 ./config/ 属于同一个配置组，profile 专用内容高于该组的基础文件。
	if cfg.Port != 2221 {
		t.Fatalf("default location profile file should override config base file: %d", cfg.Port)
	}

	writeNamed(t, dir, "application-dev.yml", "netty:\n  server:\n    port: 4444\n")
	writeNamed(t, filepath.Join(dir, "config"), "application-dev.yml", "netty:\n  server:\n    port: 5555\n")
	cfg, err = Load([]string{"--spring.profiles.active=dev"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 5555 {
		t.Fatalf("config directory profile file should win: %d", cfg.Port)
	}
}

func TestAdditionalLocationOutranksPrimaryAndIsPerLocation(t *testing.T) {
	primary := t.TempDir()
	additionalLow := t.TempDir()
	additionalHigh := t.TempDir()
	writeNamed(t, primary, "application.yml", "netty:\n  server:\n    port: 1111\n")
	writeNamed(t, additionalLow, "application.yml", "netty:\n  server:\n    port: 2221\n")
	writeNamed(t, additionalLow, "application-dev.yml", "netty:\n  server:\n    port: 2222\n")
	writeNamed(t, additionalHigh, "application.yml", "netty:\n  server:\n    port: 3333\n")

	cfg, err := Load([]string{
		"--spring.config.location=classpath:/," + primary,
		"--spring.config.additional-location=" + additionalLow + "," + additionalHigh,
		"--spring.profiles.active=dev",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// additional-location 高于主位置，且每项独立：靠后的 high 基础文件覆盖
	// 靠前的 low profile 文件。
	if cfg.Port != 3333 {
		t.Fatalf("additional location precedence mismatch: %d", cfg.Port)
	}
}

func TestCyclicYAMLAliasIsRejected(t *testing.T) {
	path := writeConfig(t, `
netty: &loop
  server:
    host: 127.0.0.1
    loop: *loop
`)
	done := make(chan error, 1)
	go func() {
		_, err := Load([]string{"--spring.config.additional-location=" + path}, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cyclic YAML alias should fail")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cyclic YAML alias did not terminate")
	}
}

func TestConfigErrorsDoNotEchoConfidentialValues(t *testing.T) {
	secret := "supersecretvalue"
	_, err := Load(nil, []string{"HSM_MASTERKEYS_000=" + secret})
	if err == nil {
		t.Fatal("invalid master key should fail")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked configuration value: %v", err)
	}

	_, err = Load([]string{"--netty.server.port=" + secret}, nil)
	if err == nil {
		t.Fatal("invalid port should fail")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked configuration value: %v", err)
	}
}

func TestDefaultLocationProfileDocumentKeepsLocationPrecedence(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeNamed(t, dir, "application.yml", `
netty:
  server:
    port: 1111
---
spring:
  config:
    activate:
      on-profile: dev
netty:
  server:
    port: 2222
`)
	writeNamed(t, filepath.Join(dir, "config"), "application.yml", "netty:\n  server:\n    port: 3333\n")

	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(previous) }()

	cfg, err := Load([]string{"--spring.profiles.active=dev"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// on-profile 文档仍属于 ./application.yml 这个位置，不能越过 ./config/ 的基础文件。
	if cfg.Port != 3333 {
		t.Fatalf("on-profile document precedence mismatch: %d", cfg.Port)
	}
}

func TestOverriddenUnresolvedPlaceholderDoesNotFailEarly(t *testing.T) {
	path := writeConfig(t, `
netty:
  server:
    port: ${RACAL_MISSING_PORT}
hsm:
  frame-timeout: ${RACAL_MISSING_TIMEOUT}
`)
	cfg, err := Load([]string{
		"--spring.config.additional-location=" + path,
		"--netty.server.port=1234",
		"--hsm.frame-timeout=5s",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 1234 || cfg.FrameTimeout != 5*time.Second {
		t.Fatalf("overrides not applied: %+v", cfg)
	}

	if _, err := Load([]string{"--spring.config.additional-location=" + path}, nil); err == nil {
		t.Fatal("unresolved placeholder in the winning value should fail")
	}
}

func TestGoLogLevelEnvironmentWinsOverLegacyName(t *testing.T) {
	cfg, err := Load(nil, []string{
		"LOGGING_LEVEL_LDS_RACAL=INFO",
		"RACAL_LOG_LEVEL=DEBUG",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Debug {
		t.Fatal("RACAL_LOG_LEVEL should win over the legacy name")
	}
}

func TestReplacingConfigLocationRequiresExplicitMasterKeys(t *testing.T) {
	path := writeConfig(t, "hsm:\n  frame-timeout: 5s\n")
	args := []string{"--spring.config.location=" + path}
	if _, err := Load(args, []string{"HSM_MASTER_KEY_000=" + DefaultMasterKeys["000"]}); err == nil || !strings.Contains(err.Error(), "master-keys.000") {
		t.Fatalf("replacement location should not inherit packaged master keys: %v", err)
	}
	var env []string
	for code, key := range DefaultMasterKeys {
		env = append(env, "HSM_MASTERKEYS_"+code+"="+key)
	}
	args = append(args, "--hsm.master-keys.00A="+DefaultMasterKeys["00A"])
	cfg, err := Load(args, env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 1668 || cfg.FrameTimeout != 5*time.Second {
		t.Fatalf("replacement location did not use framework defaults: port %d, timeout %s", cfg.Port, cfg.FrameTimeout)
	}
}

func TestUppercaseMasterKeyTypePreservesOverrides(t *testing.T) {
	key := strings.Repeat("ab", 16)
	for _, source := range []struct {
		args []string
		env  []string
	}{
		{env: []string{"RACAL_MASTER_KEY_00A=" + key}},
		{env: []string{"HSM_MASTER_KEY_00A=" + key}},
		{args: []string{"--hsm.master-keys.00A=" + key}},
	} {
		cfg, err := Load(source.args, source.env)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MasterKeys["00A"] != key {
			t.Fatal("the 00A override did not reach the configured key provider")
		}
	}
}

func TestGoJSONConfig(t *testing.T) {
	dir := t.TempDir()
	writeNamed(t, dir, "config.json", `{"server":{"port":1234,"head-length":4,"port-override":6789},"profile":"dev"}`)
	custom := writeNamed(t, dir, "custom.json", `{"server":{"port":2345}}`)
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(workingDir) }()

	cfg, err := Load(nil, nil)
	if err != nil || cfg.Port != 1234 || cfg.HeadLength != 4 || cfg.ListenerPort("racal") != 6789 || !cfg.Debug {
		t.Fatalf("default JSON config was not loaded: %v", err)
	}
	cfg, err = Load([]string{"--config", custom}, nil)
	if err != nil || cfg.Port != 2345 || cfg.HeadLength != DefaultHeadLength {
		t.Fatalf("explicit JSON config was not loaded: %v", err)
	}
	cfg, err = Load([]string{"--config", custom, "--port=3456"}, []string{"RACAL_PORT=4567"})
	if err != nil || cfg.Port != 3456 || cfg.HeadLength != DefaultHeadLength {
		t.Fatalf("explicit JSON config precedence failed: %v", err)
	}
	cfg, err = Load(nil, []string{"RACAL_CONFIG=" + custom, "RACAL_PORT=4567", "NETTY_SERVER_PORT=5678"})
	if err != nil || cfg.Port != 4567 || cfg.FrameTimeout != DefaultFrameTimeout {
		t.Fatalf("environment did not override JSON config: %v", err)
	}

	bad := writeNamed(t, dir, "bad.json", `{"server": null}`)
	if _, err := Load([]string{"--config", bad}, nil); err == nil {
		t.Fatal("invalid JSON configuration must fail")
	}
}

func TestLogLevelThresholdsInConfig(t *testing.T) {
	cases := []struct {
		name      string
		wantLevel logging.Level
		wantDebug bool
	}{
		{"trace", logging.LevelTrace, true},
		{"DEBUG", logging.LevelDebug, true},
		{"info", logging.LevelInfo, false},
		{"warn", logging.LevelWarn, false},
		{"error", logging.LevelError, false},
		{"off", logging.LevelOff, false},
	}
	for _, tc := range cases {
		cfg, err := Load([]string{"--log-level=" + tc.name, "--profile=dev"}, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if cfg.LogLevel != tc.wantLevel || cfg.Debug != tc.wantDebug {
			t.Fatalf("%s: got level=%v debug=%v", tc.name, cfg.LogLevel, cfg.Debug)
		}
	}
	if _, err := Load([]string{"--log-level=verbose"}, nil); err == nil {
		t.Fatal("invalid log level should fail")
	}
}
