//go:build linux

package executor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

type fileMonitorCheckpoint struct {
	SiteID    string
	Path      string
	Baseline  string
	Before    moduleFile
	After     moduleFile
	Parent    fileMonitorRestoreWitness
	Target    fileMonitorRestoreWitness
	Signature string
}

func fileMonitorCheckpointName(path string) string {
	return ".undo-" + core.Hash(path) + ".json"
}

func fileMonitorCheckpointSignature(record fileMonitorCheckpoint, key []byte) string {
	record.Signature = ""
	body, _ := json.Marshal(record)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("panel-file-monitor-restore-undo-v1\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Service) saveFileMonitorCheckpoint(d *modulePrivateDirectory, record fileMonitorCheckpoint) error {
	key, err := s.existingBaselineKey()
	if err != nil || !d.current() {
		return errors.New("恢复副本的签名记录无法保存")
	}
	record.Signature = fileMonitorCheckpointSignature(record, key)
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	fd, err := d.Open(".")
	if err != nil {
		return err
	}
	defer fd.Close()
	if err := writePrivateBackupJSONAt(fd, fileMonitorCheckpointName(record.Path), raw); err != nil {
		return err
	}
	if !d.current() {
		return errors.New("签名备份目录已变化，无法核对撤销记录")
	}
	return nil
}

func (s *Service) readFileMonitorCheckpoint(d *modulePrivateDirectory, site, path string) (fileMonitorCheckpoint, error) {
	var record fileMonitorCheckpoint
	name := fileMonitorCheckpointName(path)
	file, err := d.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) && d.current() {
		return record, errors.New("此路径没有已核对的撤销记录")
	}
	if err != nil {
		return record, errors.New("撤销记录不可读取")
	}
	defer file.Close()
	info, err := file.Stat()
	const maxSize = 16384
	if err != nil || !moduleRecordInfo(info, false, false) || info.Size() < 1 || info.Size() > maxSize {
		return record, errors.New("撤销记录的类型、权限或大小无效")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	latest, statErr := d.Lstat(name)
	if err != nil || statErr != nil || int64(len(raw)) != info.Size() || !moduleRecordInfo(latest, false, false) ||
		fileMonitorWitness(info) != fileMonitorWitness(latest) || !d.current() || json.Unmarshal(raw, &record) != nil {
		return record, errors.New("撤销记录无法核对")
	}
	key, err := s.existingBaselineKey()
	if err != nil || record.SiteID != site || record.Path != path ||
		!hmac.Equal([]byte(record.Signature), []byte(fileMonitorCheckpointSignature(record, key))) {
		return record, errors.New("撤销记录签名或路径不匹配")
	}
	return record, nil
}
