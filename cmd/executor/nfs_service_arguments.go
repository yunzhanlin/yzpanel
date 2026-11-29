package main

import "errors"

func validateNFSServiceArguments(argv []string) (bool, error) {
	if len(argv) == 1 {
		switch argv[0] {
		case "--serve-nfs-server":
			return false, nil
		case "--recover-nfs-server":
			return true, nil
		}
	}
	return false, errors.New("NFS service requires one exact fixed serve or recovery entry")
}
