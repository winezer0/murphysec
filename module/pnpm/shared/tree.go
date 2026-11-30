package shared

import "github.com/winezer0/murphysec/model"

type DepTree struct {
	Name         string
	Dependencies []model.DependencyItem
}
