package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// outputPermissions keeps every output file readable only by its owner,
// because outputs can hold private keys and shared secrets.
const outputPermissions = 0o600

var errSize = errors.New("unexpected file size")

// splitPath splits name into its directory and file name. The directory is
// "." when name has no directory part.
func splitPath(name string) (string, string) {
	dir, base := filepath.Split(name)
	if dir == "" {
		dir = "."
	}

	return dir, base
}

// read returns the contents of the file name, which must be exactly size bytes.
// os.OpenInRoot stops symbolic links from leaving the file's directory.
func read(name string, size int64) ([]byte, error) {
	dir, base := splitPath(name)

	file, err := os.OpenInRoot(dir, base)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", name, err)
	}

	return readFrom(file, name, size)
}

// readFrom reads exactly size bytes from file and then closes it. name is
// used only in error messages.
func readFrom(file io.ReadCloser, name string, size int64) ([]byte, error) {
	// Read one extra byte to detect files that are too large.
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

// output is a file to create and the data to write to it.
type output struct {
	name string
	data []byte
}

// destination is an output file that has been created but not yet written.
type destination struct {
	root *os.Root       // directory that contains the file
	file io.WriteCloser // the newly created, empty file
	base string         // file name inside root, used for removal
	data []byte         // data to write
}

// reserve creates the output file. It fails if the file already exists.
func reserve(item output) (destination, error) {
	dir, base := splitPath(item.name)

	root, err := os.OpenRoot(dir)
	if err != nil {
		return destination{}, fmt.Errorf("open output directory: %w", err)
	}

	file, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, outputPermissions)
	if err != nil {
		return destination{}, fmt.Errorf("create %q: %w", item.name, errors.Join(err, root.Close()))
	}

	return destination{root: root, file: file, base: base, data: item.data}, nil
}

// save creates every output before writing key material. On error it tries
// to remove all files created by this call and reports any removal errors.
func save(outputs ...output) error {
	return saveWithReserve(reserve, outputs...)
}

// saveWithReserve is save with an injectable reserve function for tests.
func saveWithReserve(reserveOutput func(output) (destination, error), outputs ...output) (result error) {
	reserved := make([]destination, 0, len(outputs))

	defer func() {
		// Close every file first, so that close errors also cause removal.
		for _, dest := range reserved {
			result = errors.Join(result, dest.file.Close())
		}

		for _, dest := range reserved {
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

		reserved = append(reserved, dest)
	}

	for _, dest := range reserved {
		_, err := dest.file.Write(dest.data)
		if err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	}

	return nil
}
