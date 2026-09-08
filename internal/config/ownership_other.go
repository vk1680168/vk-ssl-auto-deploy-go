//go:build !unix

package config

import "os"

func preserveOwnership(*os.File, os.FileInfo) error { return nil }
