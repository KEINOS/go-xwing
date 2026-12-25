package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var errSize = errors.New("unexpected file size")

func read(name string, size int64) ([]byte, error) {
	dir, base := filepath.Split(name)

	if dir == "" {
		dir = "."
	}

	file, err := os.OpenInRoot(dir, base)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", name, err)
	}

	return readFrom(file, name, size)
}

func readFrom(file io.ReadCloser, name string, size int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(file, size+1))

	err = errors.Join(err, file.Close())
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", name, err)
	}

	if int64(len(data)) != size {
		return nil, fmt.Errorf("%w: %q must contain %d bytes", errSize, name, size)
	}

	return data, nil
}

type output struct {
	name string
	data []byte
}

type destination struct {
	root *os.Root
	file io.WriteCloser
	base string
	data []byte
}

func reserve(item output) (destination, error) {
	const permissions = 0o600

	var dest destination

	dir, base := filepath.Split(item.name)
	if dir == "" {
		dir = "."
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return dest, fmt.Errorf("open output directory: %w", err)
	}

	file, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, permissions)
	if err != nil {
		return dest, fmt.Errorf("create %q: %w", item.name, errors.Join(err, root.Close()))
	}

	return destination{root, file, base, item.data}, nil
}

// Reserve every path exclusively before writing any key material.
func save(outputs ...output) error {
	return saveWithReserve(reserve, outputs...)
}

func saveWithReserve(reserveOutput func(output) (destination, error), outputs ...output) (result error) {
	files := make([]destination, 0, len(outputs))
	defer func() {
		for _, dest := range files {
			result = errors.Join(result, dest.file.Close())
		}

		for _, dest := range files {
			if result != nil {
				result = errors.Join(result, dest.root.Remove(dest.base))
			}

			_ = dest.root.Close()
		}
	}()

	for _, item := range outputs {
		dest, err := reserveOutput(item)
		if err != nil {
			return err
		}

		files = append(files, dest)
	}

	for _, dest := range files {
		_, err := dest.file.Write(dest.data)
		if err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	}

	return nil
}
