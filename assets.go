// Package dslogport holds files that the build embeds from the repository root.
package dslogport

import "embed"

//go:embed LICENSE
var License string

//go:embed LICENSE.sha256
var LicenseDigest string

//go:embed web/*
var Web embed.FS
