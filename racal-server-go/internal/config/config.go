// Package config 加载服务配置文件、环境变量和命令行参数。
package config

import (
	"fmt"
	"strings"
	"time"

	"racal-server-go/internal/logging"
	"racal-server-go/internal/protocol"
)

const (
	DefaultHost                 = "0.0.0.0"
	DefaultPort                 = 10081
	DefaultFrameTimeout         = 60 * time.Second
	DefaultHeadLength           = 0
	DefaultMaxConnections       = 4096
	DefaultWriteBufferHighBytes = 65536
	DefaultLogFormat            = "json"
	DefaultWorkerID             = 2
	DefaultWorkerThreads        = 0
	DefaultUseEpoll             = true
	DefaultBacklog              = 1024
	DefaultReuseAddress         = true
	DefaultTCPNoDelay           = true
	// MaxHeadLength 与 Java 的 FrameCodec.MAX_PAYLOAD_LENGTH - 4 一致。
	MaxHeadLength = 32767 - 4

	// snowflakeWorkerBits 对应 Java SnowflakeId 的 10 位节点号。
	snowflakeWorkerBits = 10
	// MaxSnowflakeWorkerID 是 Java SnowflakeId 允许的最大 workerId。
	MaxSnowflakeWorkerID = (1 << snowflakeWorkerBits) - 1
)

// DefaultMasterKeys 来自 Java 的 application.yml，全部是仓库自带的合成样例值。
// 部署时应通过 RACAL_MASTER_KEY_* 或外部配置文件替换。
var DefaultMasterKeys = map[string]string{
	"000": "24b37c90da6b0d5f41ab4ba010c08366",
	"001": "0774b1098bc8cc23b3949779d02ecedc",
	"002": "8a1f2c3d4e5f60718293a4b5c6d7e8f9",
	"003": "b7589672dfbf5ef16eb032ae2a580e27",
	"008": "48b6cfd4f9a75497262383990e329ab9",
	"00A": "1fb97b970cbc38ba283c1b865ad5ded0",
}

// Config 是服务运行配置。
type Config struct {
	Host                 string
	Port                 int
	PortMap              map[string]int
	Enabled              bool
	WorkerThreads        int
	UseEpoll             bool
	Backlog              int
	ReuseAddress         bool
	TCPNoDelay           bool
	FrameTimeout         time.Duration
	HeadLength           int
	MaxConnections       int
	WriteBufferHighBytes int
	WorkerID             int64

	MasterKeys map[string]string
	Keys       *ConfiguredMasterKeyProvider

	Debug       bool
	LogLevel    logging.Level
	LogFormat   string
	Profiles    []string
	ConfigFiles []string

	logLevelExplicit bool
}

// Default 返回与 Java application.yml 一致的默认配置。
func Default() *Config {
	masterKeys := make(map[string]string, len(DefaultMasterKeys))
	for key, value := range DefaultMasterKeys {
		masterKeys[key] = value
	}
	return &Config{
		Host:                 DefaultHost,
		Port:                 DefaultPort,
		PortMap:              map[string]int{},
		Enabled:              true,
		WorkerThreads:        DefaultWorkerThreads,
		UseEpoll:             DefaultUseEpoll,
		Backlog:              DefaultBacklog,
		ReuseAddress:         DefaultReuseAddress,
		TCPNoDelay:           DefaultTCPNoDelay,
		FrameTimeout:         DefaultFrameTimeout,
		HeadLength:           DefaultHeadLength,
		MaxConnections:       DefaultMaxConnections,
		WriteBufferHighBytes: DefaultWriteBufferHighBytes,
		WorkerID:             DefaultWorkerID,
		MasterKeys:           masterKeys,
		LogLevel:             logging.LevelInfo,
		LogFormat:            DefaultLogFormat,
	}
}

// ListenerPort 返回监听器 racal 的最终端口，语义与 Java Endpoint.resolveListeners 一致：
// server.port-map 优先（允许 0 表示临时端口），否则使用 server.port。
func (c *Config) ListenerPort(name string) int {
	if port, ok := c.portMapValue(name); ok {
		return port
	}
	return c.Port
}

func (c *Config) portMapValue(name string) (int, bool) {
	if port, ok := c.PortMap[name]; ok {
		return port, true
	}
	for key, port := range c.PortMap {
		if strings.EqualFold(key, name) {
			return port, true
		}
	}
	return 0, false
}

// Validate 校验配置并加载主密钥。
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return protocol.NewConfigError("server.host must be set")
	}
	if err := validatePort(c.Port); err != nil {
		return err
	}
	for name, port := range c.PortMap {
		if err := validatePort(port); err != nil {
			return protocol.NewConfigError(fmt.Sprintf(
				"server.port-map.%s: %s", name, err.Error()))
		}
	}
	if c.WorkerThreads < 0 {
		return protocol.NewConfigError("server.worker-threads must be nonnegative")
	}
	if c.Backlog < 0 {
		return protocol.NewConfigError("server.backlog must be nonnegative")
	}
	if c.FrameTimeout <= 0 {
		return protocol.NewConfigError("server.frame-timeout must be positive")
	}
	if c.HeadLength < 0 || c.HeadLength > MaxHeadLength {
		return protocol.NewConfigError("server.head-length is outside the supported frame range")
	}
	if c.MaxConnections <= 0 {
		return protocol.NewConfigError("server.max-connections must be positive")
	}
	if c.WriteBufferHighBytes < 1024 {
		return protocol.NewConfigError("server.write-buffer-high-bytes must be at least 1024")
	}
	if !c.logLevelExplicit && c.Debug && c.LogLevel > logging.LevelDebug {
		c.LogLevel = logging.LevelDebug
	}
	if c.LogLevel < logging.LevelTrace || c.LogLevel > logging.LevelOff {
		return protocol.NewConfigError("logging.level must be one of trace, debug, info, warn, error, off")
	}
	c.Debug = c.LogLevel <= logging.LevelDebug
	switch strings.ToLower(c.LogFormat) {
	case "json":
		c.LogFormat = "json"
	case "text":
		c.LogFormat = "text"
	default:
		return protocol.NewConfigError("logging.format must be json or text")
	}
	if c.WorkerID < 0 || c.WorkerID > MaxSnowflakeWorkerID {
		return protocol.NewConfigError(fmt.Sprintf(
			"server.worker-id must be between 0 and %d", MaxSnowflakeWorkerID))
	}
	provider, err := NewConfiguredMasterKeyProvider(c.MasterKeys)
	if err != nil {
		return err
	}
	c.Keys = provider
	return nil
}

func validatePort(port int) error {
	if port < 0 || port > 65535 {
		return fmt.Errorf("server port is outside 0–65535: %d", port)
	}
	return nil
}

// LogConfig 返回日志初始化参数。
func (c *Config) LogConfig() (format string, debug bool, workerID int64) {
	return c.LogFormat, c.Debug, c.WorkerID
}
