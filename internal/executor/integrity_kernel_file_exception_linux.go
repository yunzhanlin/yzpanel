//go:build linux

package executor

import (
	"errors"
	"os"
)

func readIntegrityKernelFileException(public *os.File, path string) (integrityKernelFileException, error) {
	file, err := openIntegrityFlagTarget(public, path, false)
	if err != nil {
		return integrityKernelFileException{}, err
	}
	defer file.Close()
	state, err := readIntegrityInodeFlags(file, false)
	if err != nil {
		return integrityKernelFileException{}, err
	}
	return integrityKernelFileException{Path: path, Device: state.Identity.Device, Inode: state.Identity.Inode}, nil
}

func verifyIntegrityKernelFileException(public *os.File, expected integrityKernelFileException) error {
	actual, err := readIntegrityKernelFileException(public, expected.Path)
	if err != nil || actual != expected {
		return errors.New("企业防篡改的原文件例外无法核对：" + expected.Path)
	}
	return nil
}

func integrityKernelFileExceptionsByPath(entries []integrityKernelFileException) map[string]integrityKernelFileException {
	index := make(map[string]integrityKernelFileException, len(entries))
	for _, entry := range entries {
		index[entry.Path] = entry
	}
	return index
}
