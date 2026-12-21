//go:build windows

package main

func validateAgentConfigOwner(_, _ string, _ uint32) error { return nil }
