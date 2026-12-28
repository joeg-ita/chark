//go:build !linux || race

package jobs

// limitsMemory says whether limitMemory works.
const limitsMemory = false

// limitMemory cannot do more than the limit of the collector: other systems ignore those on the
// memory, and the race detector takes more than any of them.
func limitMemory(int64) {}
