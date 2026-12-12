//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const siteRedisSocketACL = "system.posix_acl_access"

func phpSessionRedisDirectoryACL(siteUID uint32) []byte {
	const (
		owner = 0x01
		user  = 0x02
		group = 0x04
		mask  = 0x10
		other = 0x20
	)
	// Linux filesystem ACL ABI: version first, then ordered owner, named
	// website, group, mask and other entries. Only the website may traverse.
	wire := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range []struct {
		tag, permission uint16
		id              uint32
	}{{owner, 7, ^uint32(0)}, {user, 1, siteUID}, {group, 7, ^uint32(0)}, {mask, 7, ^uint32(0)}, {other, 0, ^uint32(0)}} {
		wire = binary.LittleEndian.AppendUint16(wire, entry.tag)
		wire = binary.LittleEndian.AppendUint16(wire, entry.permission)
		wire = binary.LittleEndian.AppendUint32(wire, entry.id)
	}
	return wire
}

func permitPHPSessionRedisSocket(instance core.RedisInstance, uid, gid uint32) error {
	failure := errors.New("无法核对 PHP 会话专用 Redis 套接字权限")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	account, err := memcachedUnixSystemAccount(ctx, instance.PHPSessionSiteID)
	if err != nil || account.UID == 0 || account.UID == uid || instance.Port != 0 {
		return failure
	}
	dir, before, err := openRedisRuntimeDirectory(redisRunDirectory(instance.ID), redisServiceAccount{UID: uid, GID: gid}, true)
	if err != nil {
		return failure
	}
	defer dir.Close()
	fd := int(dir.Fd())
	expected := phpSessionRedisDirectoryACL(account.UID)
	raw := make([]byte, len(expected)+1)
	n, err := unix.Fgetxattr(fd, siteRedisSocketACL, raw)
	if err != nil && !errors.Is(err, unix.ENODATA) || err == nil && !bytes.Equal(raw[:n], expected) {
		return failure
	}
	if err != nil && unix.Fsetxattr(fd, siteRedisSocketACL, expected, unix.XATTR_CREATE) != nil {
		return failure
	}
	n, err = unix.Fgetxattr(fd, siteRedisSocketACL, raw)
	named, identityErr := os.Lstat(redisRunDirectory(instance.ID))
	if err != nil || identityErr != nil || !bytes.Equal(raw[:n], expected) || !os.SameFile(before, named) ||
		!redisRuntimeDirectoryInfo(named, redisServiceAccount{UID: uid, GID: gid}) {
		return failure
	}
	return nil
}

func readPHPSessionRedisBinding(site string) (core.Site, error) {
	var result core.Site
	if !core.ValidID(site) {
		return result, errors.New("PHP 会话网站身份无效")
	}
	bindings, err := openMariaDBCredentialRoot(filepath.Join(phpConfigRoot, "bindings"))
	if err != nil {
		return result, err
	}
	defer bindings.Close()
	raw, err := phpWakeReadPrivate(bindings, site+".json", 131072)
	if err != nil {
		return result, err
	}
	if json.Unmarshal(raw, &result) != nil {
		return result, errors.New("PHP 会话网站当前绑定无法核对")
	}
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(raw, canonical) || result.ID != site ||
		result.RuntimeInstanceID != core.PHPInstanceID(result) ||
		(result.PHPVersionID != "" && !validPoolSite(result)) ||
		(result.PHPVersionID == "" && core.PHPSessionRedisInstance(result.Settings.PHP) != "") {
		return result, errors.New("PHP 会话网站当前绑定无法核对")
	}
	return result, nil
}

func verifyPHPSessionRedisAccount(ctx context.Context, site string) error {
	denied := errors.New("无法验证本站的专用 PHP-FPM 账户")
	authority, err := openMemcachedUpdateCoreAuthority(ctx)
	if err != nil {
		return denied
	}
	defer authority.Close()
	store := &core.Store{DB: authority.db}
	current, err := store.Site(site)
	if err != nil || !authority.current() {
		return denied
	}
	binding, err := readPHPSessionRedisBinding(site)
	if err != nil || !memcachedUnixSiteBindingMatches(binding, current) {
		return denied
	}
	dir, err := openMariaDBCredentialRoot(filepath.Join(phpConfigRoot, core.PHPInstanceID(binding)))
	if err != nil {
		return denied
	}
	defer dir.Close()
	raw, err := phpWakeReadConfig(dir)
	if err != nil || string(raw) != phpPoolConfiguration(binding, filepath.Join("/srv/panel/sites", site)) {
		return denied
	}
	if _, err := memcachedUnixSystemAccount(ctx, site); err != nil {
		return denied
	}
	latest, err := store.Site(site)
	now, bindingErr := readPHPSessionRedisBinding(site)
	newConfig, configErr := phpWakeReadConfig(dir)
	if err != nil || bindingErr != nil || configErr != nil || !authority.current() ||
		!memcachedUnixSiteBindingMatches(now, latest) || !memcachedUnixSiteBindingMatches(now, current) ||
		!bytes.Equal(raw, newConfig) {
		return denied
	}
	return nil
}

// An exclusive native lifecycle lock prevents detaching, deleting, or stopping
// Redis while a site worker is verifying and committing a new FPM binding.
func lockUnusedPHPSessionRedis(ctx context.Context, instance core.RedisInstance) (*os.File, error) {
	lock, err := runtimeMutationLock(ctx)
	if err != nil {
		return nil, err
	}
	current, err := readRedis(instance.ID)
	if err != nil || current.PHPSessionSiteID != instance.PHPSessionSiteID ||
		current.CreatedAt != instance.CreatedAt || current.ReleaseID != instance.ReleaseID {
		lock.Close()
		return nil, errors.New("PHP 会话专用 Redis 实例身份已变化")
	}
	binding, err := readPHPSessionRedisBinding(current.PHPSessionSiteID)
	if err != nil && !errors.Is(err, os.ErrNotExist) || core.PHPSessionRedisInstance(binding.Settings.PHP) == instance.ID {
		lock.Close()
		return nil, errors.New("请先在网站 PHP 设置切回文件会话，再停止或删除专用 Redis")
	}
	return lock, nil
}

func validatePHPSessionRedis(site string, settings *core.PHPSettings) error {
	id := core.PHPSessionRedisInstance(settings)
	if id == "" {
		return nil
	}
	instance, err := readRedis(id)
	if err != nil || instance.PHPSessionSiteID != site || instance.Port != 0 ||
		validateRedisServingAuth(instance) != nil {
		return errors.New("该网站的专用 Redis 会话实例未准备好，请在软件商店核对状态")
	}
	return nil
}
