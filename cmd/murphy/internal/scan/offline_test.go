package scan

import "testing"

func TestOfflineCLIContract(t *testing.T) {
	for _, flag := range []string{"--offline", "--offline=true", "--offline=false"} {
		t.Run(flag, func(t *testing.T) {
			command := SbomScan()
			if err := command.ParseFlags([]string{flag, "--build=off"}); err != nil {
				t.Fatal(err)
			}
			offline, err := command.Flags().GetBool("offline")
			if err != nil || offline != (flag != "--offline=false") {
				t.Fatalf("offline=%t err=%v", offline, err)
			}
			second := SbomScan()
			if value, err := second.Flags().GetBool("offline"); err != nil || value {
				t.Fatal("policy leaked to another command")
			}
		})
	}
}
