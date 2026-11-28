//go:build linux

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
)

// Historical capture admission reuses the active-file validator's complete
// immutable-byte protocol. Stored Python/cache bytes are never executed.
// The current daemon, native policy and write authority are separate checks.
func intrusionTargetArchiveCaptureProtocol(a intrusionStartupTargetArchive, g intrusionBackendGuard) error {
	if g.Startup == nil || g.Startup.Format != 4 || g.Protection == nil {
		return errors.New("目标归档捕获缺原格式4控制")
	}
	base := intrusionStartupGateDirectory + "/" + intrusionBackendOperationName(g) + "/" + g.Protection.Control + "/"
	originalPath := filepath.Join(g.Startup.HandoffRoot, filepath.FromSlash(strings.TrimSuffix(base, "/")))
	read := func(name string) ([]byte, error) {
		raw := a.Startup.Files[base+name]
		if len(raw) == 0 || len(raw) > 256<<10 {
			return nil, errors.New("目标归档缺原完整有界捕获记录")
		}
		return raw, nil
	}
	intent, err := validateIntrusionStartupCaptureContent(read, g.Protection.Control, originalPath, g.Startup.HandoffRoot, g, a.Guard)
	if err != nil {
		return err
	}
	known := intrusionStartupCaptureKnownNames(intent.Control)
	cacheName := "__pycache__/current_" + intent.Control + ".cpython-311.pyc"
	cacheDirectory, cacheFiles := false, 0
	for _, pin := range a.Startup.Entries {
		if !strings.HasPrefix(pin.Label, base) {
			continue
		}
		leaf := strings.TrimPrefix(pin.Label, base)
		if leaf == "__pycache__" {
			if pin.Mode != uint32(os.ModeDir|0700) {
				return errors.New("目标归档缓存不是原私有目录")
			}
			cacheDirectory = true
			continue
		}
		if leaf == cacheName {
			if pin.Mode != 0600 || pin.Size <= 0 || pin.Size > 512<<10 {
				return errors.New("目标归档缓存不是原有界单件")
			}
			cacheFiles++
			continue
		}
		if !known[leaf] || leaf == "__pycache__" || pin.Mode != 0600 || pin.Size > 256<<10 {
			return errors.New("目标归档捕获含未知叶、嵌套目录或非原文件")
		}
	}
	if cacheDirectory != (cacheFiles == 1) || cacheFiles > 1 {
		return errors.New("目标归档缓存库存不完整")
	}
	var capture intrusionStartupCapture
	var model intrusionStartupProtectionModel
	modelRaw := a.Startup.Files[intrusionStartupProtectionDirectory+"/"+intrusionBackendOperationName(g)+"/"+g.Protection.Control+"/model.json"]
	if decodeIntrusionV2JSON(a.Startup.Files[base+"snapshot.json"], &capture) != nil || decodeIntrusionV2JSON(modelRaw, &model) != nil ||
		capture.ModuleSHA256 != model.ModuleSHA256 || !reflect.DeepEqual(capture.Frame, model.Frame) || !reflect.DeepEqual(capture.Current, model.Current) {
		return errors.New("目标归档model不是同一原控制完整捕获")
	}
	return nil
}
