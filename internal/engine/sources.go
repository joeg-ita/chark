package engine

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/joeg-ita/chark/internal/srclang"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// sources counts the files of source code that no detector read, by language.
type sources struct {
	sync.Mutex
	files map[string]int
}

// add counts a file, if it is source code. The tests are not what is shipped.
func (s *sources) add(f plugin.FileInfo) {
	l := srclang.Of(f.Name())
	if l == "" || srclang.Test(f.Path) {
		return
	}
	s.Lock()
	defer s.Unlock()
	if s.files == nil {
		s.files = map[string]int{}
	}
	s.files[l]++
}

// warn says, once, what was not analyzed: an inventory without algorithms must not look like
// a program without cryptography.
func (s *sources) warn(scan *model.Scan) {
	if len(s.files) == 0 {
		return
	}
	var list []string
	for _, l := range slices.Sorted(maps.Keys(s.files)) {
		list = append(list, fmt.Sprintf("%s (%d)", l, s.files[l]))
	}
	scan.Warn("", "", "source files not analyzed for cryptography, because they are of dependencies or of a language without rules: "+strings.Join(list, ", "))
}
