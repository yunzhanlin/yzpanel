package executor

import (
	"os"
	"path/filepath"
)

func atomicWriteWithOwner(path string, b []byte, mode os.FileMode, owner *fileOwner) error {
	if _, err := existingFileOwner(path); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".panel-write-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if owner != nil {
		err = f.Chown(int(owner.UID), int(owner.GID))
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err == nil {
		defer dir.Close()
		err = dir.Sync()
	}
	return err
}
