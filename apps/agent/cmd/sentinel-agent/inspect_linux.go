//go:build linux

package main

import "os"

func canInspectInstallPaths() bool { return os.Geteuid() == 0 }
