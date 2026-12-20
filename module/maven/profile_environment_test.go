package maven

import (
	"context"
	"testing"
)

func TestJavaEnvironmentIsPerResolverAndCancellationDoesNotPoison(t *testing.T) {
	first := NewPomResolver(context.Background(), nil)
	second := NewPomResolver(context.Background(), nil)
	calls := 0
	probe := func(context.Context) string { calls++; return "21.0.6" }
	for i := 0; i < 4; i++ {
		if got := first.environment.get(context.Background(), probe); got != "21.0.6" {
			t.Fatalf("version=%s", got)
		}
	}
	if calls != 1 {
		t.Fatalf("one scan repeated JDK discovery %d times", calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := second.environment.get(ctx, probe); got != "" || calls != 1 {
		t.Fatal("canceled scan performed discovery")
	}
	if got := second.environment.get(context.Background(), probe); got != "21.0.6" || calls != 2 {
		t.Fatal("cancellation poisoned a subsequent scan")
	}
}
