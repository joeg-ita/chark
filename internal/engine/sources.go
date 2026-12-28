package engine

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/joeg-ita/chark/pkg/model"
)

// languages of the source code where no detector looks for cryptography. Java and Go are
// analyzed when they are compiled.
var languages = map[string]string{
	".java": "Java", ".kt": "Kotlin", ".scala": "Scala", ".go": "Go", ".py": "Python",
	".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
	".ts": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript", ".tsx": "TypeScript",
	".cs": "C#", ".c": "C/C++", ".h": "C/C++", ".cc": "C/C++", ".cpp": "C/C++", ".cxx": "C/C++", ".hpp": "C/C++",
	".php": "PHP", ".rs": "Rust", ".rb": "Ruby",
}

// sources counts the files of source code by language.
type sources struct {
	sync.Mutex
	files map[string]int
}

func (s *sources) add(ext string) {
	l, ok := languages[ext]
	if !ok {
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
	scan.Warn("", "", "the use of cryptography is not looked for in source code, only in compiled Java and Go. Files not analyzed: "+strings.Join(list, ", "))
}
