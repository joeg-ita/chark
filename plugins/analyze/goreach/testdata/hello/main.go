// Command hello calls some functions, which the test looks for in the binary.
package main

import (
	"encoding/json"
	"os"

	"gopkg.in/yaml.v3"
)

func main() {
	var v any
	if err := yaml.Unmarshal([]byte(os.Args[1]), &v); err != nil {
		panic(err)
	}
	_ = json.NewEncoder(os.Stdout).Encode(v)
}
