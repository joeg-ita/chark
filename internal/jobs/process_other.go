//go:build !unix

package jobs

import (
	"os"
	"os/exec"
)

func ownGroup(*exec.Cmd)          {}
func killGroup()                  { os.Exit(1) }
func peak(*os.ProcessState) int64 { return 0 }
func killed(error) bool           { return false }
