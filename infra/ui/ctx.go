package ui

import (
	"context"
)

type uiKeyType struct{}

var uiKey uiKeyType

func With(ctx context.Context, ui UI) context.Context {
	if ui == nil {
		panic("ui is nil")
	}
	return context.WithValue(ctx, uiKey, ui)
}

func Use(ctx context.Context) UI {
	if ctx == nil {
		return None
	}
	d, _ := ctx.Value(uiKey).(UI)
	if d == nil {
		return None
	}
	return d
}
