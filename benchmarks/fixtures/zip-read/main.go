// Read synthetic SQL Editor downloads with the pinned server's ZIP reader.
// The caller supplies the fixture password and archive only on stdin.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"

	"github.com/alexmullins/zip"
)

func main() {
	var input struct {
		Password string
		Content  []byte
	}
	if json.NewDecoder(os.Stdin).Decode(&input) != nil {
		os.Exit(1)
	}
	size := int64(len(input.Content))
	archive, err := zip.NewReader(bytes.NewReader(input.Content), size)
	if err != nil || len(archive.File) == 0 {
		os.Exit(1)
	}
	var contents [][]byte
	for _, file := range archive.File {
		if !file.IsEncrypted() {
			os.Exit(1)
		}
		file.SetPassword(input.Password)
		r, err := file.Open()
		if err != nil {
			os.Exit(2)
		}
		body, err := io.ReadAll(r)
		closeErr := r.Close()
		if err != nil || closeErr != nil {
			os.Exit(2)
		}
		contents = append(contents, body)
	}
	if json.NewEncoder(os.Stdout).Encode(contents) != nil {
		os.Exit(1)
	}
}
