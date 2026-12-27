// Command hello uses little cryptography: the test builds it for several systems.
package main

import (
	"crypto/aes"
	"crypto/md5"
	"fmt"
	"os"
)

func main() {
	b, err := aes.NewCipher([]byte(os.Args[1]))
	fmt.Println(b, err, md5.Sum([]byte(os.Args[2])))
}
