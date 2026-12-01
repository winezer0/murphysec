package ui

import (
	"context"
	"testing"
)

func TestName(t *testing.T) {
	cli{}.Display(MsgError, "Error message")
	cli{}.Display(MsgWarn, "Warn message")
	cli{}.Display(MsgNotice, "Notice message")
	cli{}.Display(MsgInfo, "Info message")
}

func TestUseReturnsNoneWhenNoUIConfigured(t *testing.T) {
	tests := []struct {
		name string
		ctx  context.Context
	}{
		{name: "nil context"},
		{name: "context without UI", ctx: context.Background()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Use(test.ctx)
			if got != None {
				t.Fatalf("Use() = %T, want None", got)
			}
			got.Display(MsgWarn, "headless scan")
		})
	}
}
