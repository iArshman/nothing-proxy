package main

import (
	"os"

	"nothing-proxy/internal/app"
)

// Overridden at build time via -ldflags in build.sh.
var (
	AppVersion       = "v1.0.0"
	DefaultGeoSource = "chocolate4u"
)

func main() {
	app.AppVersion = AppVersion
	app.DefaultGeoSource = DefaultGeoSource
	app.Run(os.Args)
}
