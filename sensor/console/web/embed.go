// Package web embeds the built Galaxy SCA console frontend.
//
// The dist directory holds Vite build output. A placeholder file is kept in
// the repository so this package compiles before the frontend has been built
// in CI; the GitHub Actions workflow builds the web app before the Go binary.
package web

import "embed"

// FS contains the Vite build output served by galaxy-console.
//
//go:embed all:dist
var FS embed.FS
