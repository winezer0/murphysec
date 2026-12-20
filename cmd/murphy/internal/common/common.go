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

type LogOptions struct {
	NoFile bool
	File   string
	Level  LogLevelFlag
}

type logOptionsKey struct{}

// DefaultLogOptions returns independent CLI logging defaults.
func DefaultLogOptions() LogOptions {
	return LogOptions{Level: LogLevelFlag{Level: logger.LevelSilent, Valid: true}}
}

// WithLogOptions binds logging to one command execution.
func WithLogOptions(ctx context.Context, options LogOptions) context.Context {
	return context.WithValue(ctx, logOptionsKey{}, options)
}

func InitLogger(ctx context.Context) (context.Context, error) {
	options, ok := ctx.Value(logOptionsKey{}).(LogOptions)
	if !ok {
		options = DefaultLogOptions()
	}
	consoleCore := zapcore.NewNopCore()
	jsonCore := zapcore.NewNopCore()

	// 如果日志文件没被禁用
	if !options.NoFile {
		// 创建日志文件
		logFile, e := logger.CreateLogFile(options.File)
		if e != nil {
			return ctx, e
		}
		// 绑定日志core
		jsonCore = zapcore.NewCore(logger.ZapConsoleEncoder, logFile, zapcore.DebugLevel)
	}

	// 有关标准错误流的日志输出
	stderr := zapcore.Lock(os.Stderr)
	if options.Level.Level > logger.LevelSilent {
		consoleCore = zapcore.NewCore(logger.ZapConsoleEncoder, stderr, options.Level.Level.ZapLevel())
	}

	loggerCore := zapcore.NewTee(consoleCore, jsonCore)
	_logger := zap.New(loggerCore, zap.AddCaller())

	_logger.Sugar().Infof("Log start: %s, %s", time.Now().Format(time.RFC3339), version.UserAgent())
	_logger.Sugar().Infof("Args: %s", utils.DesensitizedArgs)
	for _, s := range os.Environ() {
		_logger.Sugar().Debugf("Env: %s", s)
	}

	return logctx.With(ctx, _logger), nil
}
