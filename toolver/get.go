package toolver

import (
	"context"
	"reflect"
)

var Default Config
var postprocessors []func(context.Context, *Config)

type mavenCommandOverrideKey struct{}
type configKey struct{}

// WithConfig binds a private configuration snapshot to a scan invocation.
func WithConfig(ctx context.Context, config *Config) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if config == nil {
		return ctx
	}
	return context.WithValue(ctx, configKey{}, cloneConfig(config))
}

func cloneConfig(config *Config) *Config {
	copy := *config
	copy.Maven.AdditionalArgs = append([]string(nil), config.Maven.AdditionalArgs...)
	copy.Maven.AdditionalPrependArgs = append([]string(nil), config.Maven.AdditionalPrependArgs...)
	return &copy
}

func WithMavenCommandOverride(ctx context.Context, command string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, mavenCommandOverrideKey{}, command)
}

func Get(ctx context.Context) *Config {
	var r = mergeConfig(mergeConfig(&Default, getIntellijConfig()), getFromEnv())
	if ctx != nil {
		if config, ok := ctx.Value(configKey{}).(*Config); ok {
			r = cloneConfig(config)
		}
	}
	for _, it := range postprocessors {
		it(ctx, r)
	}
	if ctx != nil {
		if command, ok := ctx.Value(mavenCommandOverrideKey{}).(string); ok {
			r.Maven.MavenCommand = command
		}
	}
	return r
}

func mergeConfig(old *Config, new *Config) *Config {
	if old == nil && new == nil {
		return nil
	}
	if old == nil {
		c := *new
		return &c
	}
	if new == nil {
		c := *old
		return &c
	}

	result := *old

	mergeStruct(reflect.ValueOf(&result).Elem(), reflect.ValueOf(new).Elem())

	return &result
}

func mergeStruct(dst, src reflect.Value) {
	for i := 0; i < dst.NumField(); i++ {
		dstField := dst.Field(i)
		srcField := src.Field(i)

		if !srcField.IsValid() || !srcField.CanInterface() {
			continue
		}

		switch dstField.Kind() {
		case reflect.Struct:
			mergeStruct(dstField, srcField)
		default:
			if !srcField.IsZero() {
				if dstField.CanSet() {
					dstField.Set(srcField)
				}
			}
		}
	}
}
