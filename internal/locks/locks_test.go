package locks

import (
	"testing"
	"testing/fstest"
)

func TestLocks(t *testing.T) {
	tree := fstest.MapFS{"yarn.lock": {}, "a/b/x.txt": {}, "a/Gemfile.lock/x": {}}
	if !Here(tree, ".", "package-lock.json", "yarn.lock") || Here(tree, "a", "yarn.lock") || Here(tree, "a", "Gemfile.lock") {
		t.Error("here")
	}
	tree["w/Cargo.lock"], tree["w/Cargo.toml"], tree["w/a/Cargo.toml"] = &fstest.MapFile{}, &fstest.MapFile{Data: []byte("[workspace]")}, &fstest.MapFile{}
	lock := []string{"Cargo.lock"}
	if !Covered(tree, "w", lock, "Cargo.toml", "[workspace") || !Covered(tree, "w/a", lock, "Cargo.toml", "[workspace") || Covered(tree, "w/a", lock, "Cargo.toml", "other") ||
		Covered(tree, "w/a", lock, "none", "[workspace") || Covered(tree, "a/b", lock, "Cargo.toml", "") {
		t.Error("covered")
	}
	if Missing("a/package.json", 0) != nil || Missing("test/package.json", 3) != nil || Missing("a/package.json", 3) == nil {
		t.Error("missing")
	}
	if !Ours("web/package.json") || Ours("web/node_modules/a/package.json") {
		t.Error("ours")
	}
}
