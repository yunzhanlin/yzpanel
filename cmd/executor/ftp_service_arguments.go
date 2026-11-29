package main

import "errors"

func validateFTPServiceArguments(argv []string) (bool, error) {
	if len(argv) == 1 {
		switch argv[0] {
		case "--serve-ftp":
			return false, nil
		case "--recover-ftp":
			return true, nil
		}
	}
	return false, errors.New("FTP service requires one exact fixed serve or recovery entry")
}
