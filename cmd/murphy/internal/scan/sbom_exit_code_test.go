package scan

import (
	"errors"
	"testing"

	"github.com/winezer0/murphysec/v3/model"
)

func TestSBOMScanExitCode(t *testing.T) {
	dependency := model.DependencyItem{Component: model.Component{CompName: "library", CompVersion: "1.2.3"}}
	tests := []struct {
		name     string
		task     *model.ScanTask
		err      error
		warnings []string
		want     int
	}{
		{name: "complete inventory", task: &model.ScanTask{Modules: []model.Module{{Dependencies: []model.DependencyItem{dependency}}}}, want: sbomExitComplete},
		{name: "empty inventory", task: &model.ScanTask{}, want: sbomExitEmpty},
		{name: "partial usable inventory", task: &model.ScanTask{Modules: []model.Module{{Dependencies: []model.DependencyItem{dependency}}}}, err: errors.New("one inspector failed"), want: sbomExitPartial},
		{name: "diagnostic usable inventory", task: &model.ScanTask{Modules: []model.Module{{Dependencies: []model.DependencyItem{dependency}}}}, warnings: []string{"maven metadata unavailable"}, want: sbomExitPartial},
		{name: "failure without inventory", task: &model.ScanTask{}, err: errors.New("scan failed"), want: sbomExitFailure},
		{name: "diagnostic without inventory", task: &model.ScanTask{}, warnings: []string{"scanner could not resolve dependencies"}, want: sbomExitFailure},
		{name: "missing task is failure", want: sbomExitFailure},
		{name: "missing task with error is failure", err: errors.New("scan failed"), want: sbomExitFailure},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := sbomScanExitCode(test.task, test.err, test.warnings); got != test.want {
				t.Fatalf("sbomScanExitCode() = %d, want %d", got, test.want)
			}
		})
	}
}
