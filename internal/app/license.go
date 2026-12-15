package app

import (
	"crypto/sha256"

	"fmt"
	dslogport "github.com/DS-SolutionLab/ds-logport"
	"strings"
)

var licenseText, licenseDigest = dslogport.License, dslogport.LicenseDigest

func init() {
	if len(licenseText) < 1000 || fmt.Sprintf("%x  LICENSE", sha256.Sum256([]byte(licenseText))) != strings.TrimSpace(licenseDigest) {
		panic("missing or unapproved DS LogPort license")
	}
}
