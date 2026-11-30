package shared

import "github.com/winezer0/murphysec/v3/model"

type DepTree struct {
	Name         string
	Dependencies []model.DependencyItem
}
