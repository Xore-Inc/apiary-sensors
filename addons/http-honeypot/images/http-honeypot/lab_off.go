//go:build !lab

package main

import "net/http"

// The lab mode (lab.go) is not part of the sensor's build.

type labState struct{}

type labFields struct{}

func (s *server) labInit() {}

func (s *server) labServe(http.ResponseWriter, *http.Request, *event, []byte) bool { return false }
