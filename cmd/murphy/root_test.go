package murphy

import "testing"

func TestRemovedCommandsFailExecution(t *testing.T) {
	for _, args := range [][]string{{"scan", "."}, {"auth", "login"}, {"imagescan", "fixture"}} {
		root := rootCmd()
		root.SetArgs(args)
		if err := root.Execute(); err == nil {
			t.Fatalf("removed command accepted: %v", args)
		}
	}
}

func TestLocalOnlyCommandContract(t *testing.T) {
	root := rootCmd()
	for _, name := range []string{"sbom", "dfscan", "envscan"} {
		t.Run(name, func(t *testing.T) {
			command, _, err := root.Find([]string{name})
			if err != nil || command == root {
				t.Fatalf("local command missing: %v", err)
			}
		})
	}
	for _, name := range []string{"scan", "ideascan", "binscan", "imagescan", "auth"} {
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
