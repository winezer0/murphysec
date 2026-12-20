package common

import (
	"context"
	"github.com/winezer0/murphysec/v3/infra/logctx"
	"github.com/winezer0/murphysec/v3/logger"
	"github.com/winezer0/murphysec/v3/utils"
	"github.com/winezer0/murphysec/v3/version"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"os"
	"time"
)

var loggerInitialized = false

var (
	NoLogFile       bool
	LogFileOverride string
	LogLevel        = LogLevelFlag{
		Level: logger.LevelSilent,
		Valid: true,
	}
)

func InitLogger(ctx context.Context) (context.Context, error) {
	return InitLogger0(ctx, false)
}

func InitLogger0(ctx context.Context, mergeToStdout bool) (context.Context, error) {
	if loggerInitialized {
		panic("loggerInitialized == true")
	}

	consoleCore := zapcore.NewNopCore()
	jsonCore := zapcore.NewNopCore()

	// 如果日志文件没被禁用
	if !NoLogFile {
		// 创建日志文件
		logFile, e := logger.CreateLogFile(LogFileOverride)
		if e != nil {
			return ctx, e
		}
		// 绑定日志core
		jsonCore = zapcore.NewCore(logger.ZapConsoleEncoder, logFile, zapcore.DebugLevel)
	}

	// 有关标准错误流的日志输出
	var stderr zapcore.WriteSyncer
	if mergeToStdout {
		stderr = zapcore.Lock(os.Stdout)
	} else {
		stderr = zapcore.Lock(os.Stderr)
	}
	if LogLevel.Level > logger.LevelSilent {
		consoleCore = zapcore.NewCore(logger.ZapConsoleEncoder, stderr, LogLevel.Level.ZapLevel())
	}

	loggerCore := zapcore.NewTee(consoleCore, jsonCore)
	_logger := zap.New(loggerCore, zap.AddCaller())

	_logger.Sugar().Infof("Log start: %s, %s", time.Now().Format(time.RFC3339), version.UserAgent())
	_logger.Sugar().Infof("Args: %s", utils.DesensitizedArgs)
	for _, s := range os.Environ() {
		_logger.Sugar().Debugf("Env: %s", s)
	}
	_logger.Sugar().Infof("Machine id: %s", version.MachineId())

	loggerInitialized = true
	return logctx.With(ctx, _logger), nil
}
