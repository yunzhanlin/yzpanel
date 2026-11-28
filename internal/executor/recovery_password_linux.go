//go:build linux

package executor

import "strings"

// CLI compatibility only. Coordinated recovery receives its secret over the
// private local channel and calls the password variants without making a file.
func recoveryPassphraseFile(path string) (string, error) {
	data, err := readPrivateSystemRestoreFile(path, 258)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

func withRecoveryPassphrase[T any](path string, run func(string) (T, error)) (T, error) {
	password, err := recoveryPassphraseFile(path)
	if err != nil {
		var empty T
		return empty, err
	}
	return run(password)
}
