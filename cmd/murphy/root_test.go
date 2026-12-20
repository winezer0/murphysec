package murphy

import "testing"

func TestRemovedCommandsFailExecution(t *testing.T) {
	for _, args := range [][]string{{"scan", "."}, {"auth", "login"}, {"imagescan", "fixture"}, {"dfscan", "."}, {"internal", "scanner_scan", "."}, {"machine-id"}, {"internal", "machine-id"}} {
		root := rootCmd()
		root.SetArgs(args)
		if err := root.Execute(); err == nil {
			t.Fatalf("removed command accepted: %v", args)
		}
	}
}

func TestLocalOnlyCommandContract(t *testing.T) {
	root := rootCmd()
	for _, name := range []string{"sbom", "envscan"} {
		t.Run(name, func(t *testing.T) {
			command, _, err := root.Find([]string{name})
			if err != nil || command == root {
				t.Fatalf("local command missing: %v", err)
			}
		})
	}
	for _, name := range []string{"scan", "ideascan", "binscan", "imagescan", "auth", "dfscan", "internal", "machine-id"} {
		t.Run(name, func(t *testing.T) {
			command, _, err := root.Find([]string{name})
			if err == nil && command != root {
				t.Fatal("remote audit command retained")
			}
		})
	}
	for _, name := range []string{"token", "server", "team", "no-wait", "store-upload"} {
		if root.PersistentFlags().Lookup(name) != nil {
			t.Fatalf("remote audit flag retained: %s", name)
		}
	}
}

func TestRootFlagsAreIndependent(t *testing.T) {
	first, second := rootCmd(), rootCmd()
	if err := first.ParseFlags([]string{"--no-log-file", "--log-level=debug", "--write-log-to=first.log", "--version"}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"no-log-file": "false", "log-level": "silent", "write-log-to": "", "version": "false"} {
		if got := second.PersistentFlags().Lookup(name).Value.String(); got != want {
			t.Fatalf("%s=%s want %s", name, got, want)
		}
	}
}
