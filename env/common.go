package env

import (
	"os"
	"strconv"
	"time"
)

func envi(name string, defaultValue int) int {
	if i, e := strconv.Atoi(os.Getenv(name)); e != nil {
		return defaultValue
	} else {
		return i
	}
}

var CommandTimeout time.Duration
var envTlsAllowInsecure bool
var DoNotBuild bool
var DoNotNpmInstall bool

func init() {
	ctm := os.Getenv("COMMAND_TIMEOUT")
	ct, e := strconv.Atoi(ctm)
	if e != nil || ctm == "" {
		CommandTimeout = time.Second * 25
	} else {
		CommandTimeout = time.Second * time.Duration(ct)
	}
	allowInsecure, e := strconv.ParseBool(os.Getenv("TLS_ALLOW_INSECURE"))
	if allowInsecure && e == nil {
		envTlsAllowInsecure = true
	}
	DoNotBuild, _ = strconv.ParseBool(os.Getenv("DO_NOT_BUILD"))
	DoNotBuild2, _ := strconv.ParseBool(os.Getenv("MPS_DO_NOT_BUILD"))
	DoNotBuild = DoNotBuild || DoNotBuild2
	DoNotNpmInstall, _ = strconv.ParseBool(os.Getenv("DO_NOT_NPM_INSTALL"))
}

func TlsAllowInsecure() bool {
	return envTlsAllowInsecure
}
