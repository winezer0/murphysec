package maven

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/winezer0/murphysec/v4/env"
	"github.com/winezer0/murphysec/v4/infra/logctx"
	"github.com/winezer0/murphysec/v4/infra/logpipe"
	"github.com/winezer0/murphysec/v4/utils"
	"github.com/winezer0/processkit/processrunner"
	"go.uber.org/zap"
)

// PluginGraphCmd helper to com.github.ferstl:depgraph-maven-plugin:4.0.1:graph
type PluginGraphCmd struct {
	OutputFileName string
	Timeout        time.Duration
	ScanDir        string
	MavenCmdInfo   *MvnCommandInfo
	ErrText        string
	TimeoutKilled  bool
	detailed       bool
}

const (
	pluginGraphGoal                 = "com.github.ferstl:depgraph-maven-plugin:4.0.1:graph"
	pluginGraphFormatArgument       = "-DgraphFormat=json"
	pluginGraphFileNameArgument     = "-DoutputFileName="
	pluginGraphArtifactNameArgument = "-DuseArtifactIdInFileName=false"
	pluginGraphJavaHomeEnvironment  = "JAVA_HOME"
	pluginGraphProcessName          = "maven"
	pluginGraphDuplicatesArgument   = "-DshowDuplicates="
	pluginGraphConflictsArgument    = "-DshowConflicts="
	pluginGraphNoMergeTypes         = "-DmergeTypes=false"
	pluginGraphNoMergeClassifiers   = "-DmergeClassifiers=false"
	pluginGraphAllAttributes        = "-DshowAllAttributesForJson=true"
	pluginGraphNoSkip               = "-Ddepgraph.skip=false"
)

//func multiWriteCloser(writer ...io.Writer)io.WriteCloser {
//
//}

func (m *PluginGraphCmd) RunC(ctx context.Context) error {
	m.TimeoutKilled = false
	if ctx == nil {
		ctx = context.TODO()
	}
	logger := logctx.Use(ctx)
	if m.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, m.Timeout)
		defer cancel()
	}
	var args = []string{pluginGraphGoal, pluginGraphFormatArgument}
	args = append(args, pluginGraphDuplicatesArgument+fmt.Sprint(m.detailed),
		pluginGraphConflictsArgument+fmt.Sprint(m.detailed), pluginGraphNoMergeTypes,
		pluginGraphNoMergeClassifiers, pluginGraphAllAttributes, pluginGraphNoSkip)
	if env.TlsAllowInsecure() {
		// https://stackoverflow.com/questions/21252800/how-to-tell-maven-to-disregard-ssl-errors-and-trusting-all-certs
		args = append(args, "-Dmaven.wagon.http.ssl.ignore.validity.dates=true", "-Dmaven.resolver.transport=wagon", "-Dmaven.wagon.http.ssl.allowall=true", "-Dmaven.wagon.http.ssl.insecure=true")
	}

	if m.OutputFileName != "" {
		args = append(args, pluginGraphFileNameArgument+m.OutputFileName, pluginGraphArtifactNameArgument)
	}
	c := m.MavenCmdInfo.Command(ctx, args...)
	logStream := logpipe.NewWithOption(logpipe.Option{
		Logger: logger,
		Prefix: "mvn",
	})
	lRecorder := launchERecorder()
	defer func() { m.ErrText = lRecorder.String() }()
	var mwriter = utils.MultiWriteCloser(logStream, lRecorder)
	defer func() {
		if err := mwriter.Close(); err != nil {
			logger.Warn("Close Maven output failed", zap.Error(err))
		}
	}()
	invocation := processrunner.Invocation{
		Name: pluginGraphProcessName, Binary: c.Path, Args: c.Args[1:], Directory: m.ScanDir,
		Stdout: mwriter, Stderr: mwriter,
	}
	if m.MavenCmdInfo.JavaHome != "" {
		invocation.Environment = map[string]string{pluginGraphJavaHomeEnvironment: m.MavenCmdInfo.JavaHome}
	}
	// The shared runner owns the build tree, including cleanup if the CLI parent
	// dies. A private process group without an owner escapes platform cancellation.
	logger.Info(fmt.Sprintf("Start command: %s", c.String()), zap.String("dir", m.ScanDir))
	result, runErr := processrunner.Run(ctx, invocation, processrunner.RunOptions{
		IdleTimeout: env.CommandTimeout, StopOnIdle: env.CommandTimeout > 0,
	})
	m.TimeoutKilled = result.StopReason == processrunner.StopIdle || result.StopReason == processrunner.StopDeadline
	if m.TimeoutKilled {
		runErr = errors.Join(context.DeadlineExceeded, runErr)
	}
	if runErr != nil {
		logger.Error(ErrMvnCmd.Error(), zap.Error(runErr), zap.Int("exit_code", result.ExitCode))
		return fmt.Errorf("%w: %w", ErrMvnCmd, runErr)
	}
	logger.Info("Mvn graph command exit with no errors")
	return nil
}
