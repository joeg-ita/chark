//go:build linux && !race

package jobs

import (
	"os"
	"syscall"
)

// limitsMemory says whether limitMemory works.
const limitsMemory = true

// limitMemory makes this process, and those that it starts, fail when they ask for more, and
// makes it the first that the system ends if the memory is over.
func limitMemory(n int64) {
	_ = syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: uint64(n), Max: uint64(n)})
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0)
}
