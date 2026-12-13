package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"racal-server-go/internal/command"
	"racal-server-go/internal/config"
	"racal-server-go/internal/logging"
	"racal-server-go/internal/server"
)

const version = "1.0.0-SNAPSHOT"

func main() {
	args := os.Args[1:]
	if hasArg(args, "--help", "-h") {
		printHelp()
		return
	}
	if hasArg(args, "--version", "-V") {
		fmt.Printf("racal-server-go %s\n", version)
		return
	}

	cfg, err := config.Load(args, os.Environ())
	if err != nil {
		fallback := logging.NewWithLevel(config.DefaultLogFormat, logging.LevelInfo, config.DefaultWorkerID, os.Stdout)
		fallback.Error("", "main", "racal",
			fmt.Sprintf("service exited with error: %v", err))
		os.Exit(1)
	}

	logger := logging.NewWithLevel(cfg.LogFormat, cfg.LogLevel, cfg.WorkerID, os.Stdout)
	logger.Info("", "main", "racal",
		fmt.Sprintf("Starting racal-server-go %s", version))
	logger.Debug("", "main", "racal.config",
		fmt.Sprintf("Config{frameTimeout=%s, headLength=%d, maxConnections=%d, masterKeys=[redacted]}",
			cfg.FrameTimeout, cfg.HeadLength, cfg.MaxConnections))

	commands := command.Create(cfg.Keys, config.SecureRandomKeySource{})
	dispatcher, err := command.NewDispatcher(cfg.HeadLength, commands, logger)
	if err != nil {
		logger.Error("", "main", "racal", err.Error())
		os.Exit(1)
	}
	service := server.New(cfg, dispatcher, logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := service.Run(ctx); err != nil {
		logger.Error("", "main", "racal",
			fmt.Sprintf("service exited with error: %v", err))
		os.Exit(1)
	}
}

func hasArg(args []string, names ...string) bool {
	for _, arg := range args {
		for _, name := range names {
			if arg == name {
				return true
			}
		}
	}
	return false
}

func printHelp() {
	fmt.Printf(`racal-server-go %s

用法:
  racal-server-go [--config ./config.json] [--host 0.0.0.0] [--port 10081]

配置与环境变量:
  --config <路径>                  RACAL_CONFIG，默认 ./config.json
  --profile <名称>                 RACAL_PROFILE，dev 启用 DEBUG
  --host <地址>                    RACAL_HOST
  --port <端口>                    RACAL_PORT，0 使用临时端口
  --port-override <端口>           RACAL_PORT_OVERRIDE
  --enabled <true|false>           RACAL_ENABLED
  --backlog <数量>                 RACAL_BACKLOG
  --reuse-address <true|false>     RACAL_REUSE_ADDRESS
  --tcp-no-delay <true|false>       RACAL_TCP_NO_DELAY
  --frame-timeout <时长>           RACAL_FRAME_TIMEOUT，例如 60s
  --head-length <字节>             RACAL_HEAD_LENGTH
  --max-connections <数量>         RACAL_MAX_CONNECTIONS
  --write-buffer-high-bytes <字节> RACAL_WRITE_BUFFER_HIGH_BYTES
  --worker-id <0..1023>            RACAL_WORKER_ID
  --log-format <json|text>         RACAL_LOG_FORMAT
  --log-level <级别>               RACAL_LOG_LEVEL，trace/debug/info/warn/error/off

主密钥通过 RACAL_MASTER_KEY_<类型> 、config.json 的 master-keys 或 --master-keys.<类型> 配置。
日志默认输出 JSON，date 格式为 yyMMdd HH:mm:ss.SSS，使用本地时区。
`, version)
}
