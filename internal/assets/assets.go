package assets

import (
	"embed"
)

//go:embed static
var staticFS embed.FS

// GetStaticFS returns the filesystem containing
// static files to be served via HTTP
func GetStaticFS() embed.FS {
	return staticFS
}
