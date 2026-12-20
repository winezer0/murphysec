package maven

import (
	"context"
	"sync"
)

type javaEnvironmentKey struct{}

// Freeze tool discovery for one resolver, not for the process or future scans.
// A canceled caller must not turn a later caller's JDK into an unknown value.
type javaEnvironment struct {
	mutex   sync.Mutex
	ready   bool
	version string
}

func (e *javaEnvironment) get(ctx context.Context, probe func(context.Context) string) string {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if e.ready {
		return e.version
	}
	if ctx.Err() != nil {
		return ""
	}
	version := probe(ctx)
	if ctx.Err() == nil {
		e.version = version
		e.ready = true
	}
	return version
}
