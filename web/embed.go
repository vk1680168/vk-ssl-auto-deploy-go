package web

import "embed"

//go:embed templates/* static/stylesheets/*
var WebFS embed.FS
