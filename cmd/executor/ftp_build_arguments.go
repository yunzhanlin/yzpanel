package main

import "errors"

func validateFTPRuntimeBuildArguments(argv []string) error {
	if len(argv) != 1 || argv[0] != "--build-ftp-runtime" {
		return errors.New("FTP compiler requires one exact fixed service entry")
	}
	return nil
}
