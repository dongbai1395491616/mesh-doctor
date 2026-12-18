// Package web serves the embedded Soft-White Alabaster mesh-doctor Web Dashboard and JSON APIs.
package web

import "embed"

// StaticFS holds the embedded zero-build HTML/CSS/JS dashboard assets.
//
//go:embed static/*
var StaticFS embed.FS
