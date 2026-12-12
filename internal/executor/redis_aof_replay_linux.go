//go:build linux

package executor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var errRedisAOFReplayUpgrade = errors.New("Redis AOF 事务回放需要兼容修复；重启此实例时会保留旧配置并应用修复")

func redisLegacyAOFConfig(current string) string {
	return strings.Replace(current, "user default reset off ~* &* +@all\n", "user default reset off\n", 1)
}

// PrepareRedisAOF is the fixed Root pre-start operation. The database daemon
// keeps its read-only configuration mount and drops all bootstrap capabilities.
func PrepareRedisAOF(id string) error {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return errors.New("Redis AOF 启动准备需要 Root 和固定实例标识")
	}
	lock, err := runtimeUseLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	instance, err := readRedis(id)
	if err != nil {
		return err
	}
	return prepareRedisServingAuth(instance)
}

// A normal explicit start/restart is the only migration boundary. Inventory,
// credential reads and programme upgrades never mutate an instance's files.
func prepareRedisServingAuth(instance core.RedisInstance) error {
	err := validateRedisServingAuth(instance)
	if !errors.Is(err, errRedisAOFReplayUpgrade) {
		return err
	}
	secret, err := readRedisAuth(instance)
	if err != nil {
		return err
	}
	defer func() { secret.AdminPassword = ""; secret.AppPassword = "" }()
	next := []byte(redisInstanceConfig(instance, secret))
	if err = migrateRedisAOFConfig(redisConfig(instance.ID), []byte(redisLegacyAOFConfig(string(next))), next); err != nil {
		return err
	}
	return validateRedisServingAuth(instance)
}

func redisAOFStatEqual(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func redisAOFReadAt(dir int, name string, mode uint32, gid *uint32) ([]byte, unix.Stat_t, error) {
	var before, after, current unix.Stat_t
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, before, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = unix.Fstat(fd, &before); err != nil {
		return nil, before, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != mode || before.Uid != 0 || before.Nlink != 1 || before.Size <= 0 || before.Size > 65536 || gid != nil && before.Gid != *gid {
		return nil, before, errors.New("Redis AOF 兼容配置文件身份无效")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return nil, before, err
	}
	if unix.Fstat(fd, &after) != nil || unix.Fstatat(dir, name, &current, unix.AT_SYMLINK_NOFOLLOW) != nil || !redisAOFStatEqual(before, after) || !redisAOFStatEqual(after, current) || int64(len(raw)) != before.Size {
		return nil, before, errors.New("Redis AOF 兼容配置读取期间发生变化")
	}
	return raw, before, nil
}

// Every retained file is a separate Root-private inode. Existing witnesses
// must match exactly; interrupted preparation can be observed without replacing
// its evidence. Neither credentials nor database/AOF/RDB files are rewritten.
func redisAOFWriteOnce(dir int, name string, raw []byte) error {
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if errors.Is(err, unix.EEXIST) {
		gid := uint32(0)
		old, _, e := redisAOFReadAt(dir, name, 0600, &gid)
		if e != nil || !bytes.Equal(old, raw) {
			return errors.New("Redis AOF 兼容修复的原始证据不一致，未覆盖")
		}
		return nil
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = f.Chown(0, 0); err == nil {
		err = f.Chmod(0600)
	}
	if err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = unix.Fsync(dir)
	}
	return err
}

func migrateRedisAOFConfig(directory string, legacy, next []byte) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || bytes.Equal(legacy, next) ||
		!bytes.Equal([]byte(redisLegacyAOFConfig(string(next))), legacy) || bytes.Count(next, []byte("user default reset off ~* &* +@all\n")) != 1 {
		return errors.New("Redis AOF 兼容修复范围无效")
	}
	fd, err := openRedisConfigDirectory(directory)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err = unix.Flock(fd, unix.LOCK_EX); err != nil {
		return err
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	raw, before, err := redisAOFReadAt(fd, "redis.conf", 0640, nil)
	if err != nil {
		return err
	}
	if bytes.Equal(raw, next) {
		return nil
	}
	if !bytes.Equal(raw, legacy) {
		return errors.New("Redis 配置已自定义或变化，未进行 AOF 兼容修复")
	}
	const backup = "aof-replay-upgrade-v1"
	createdBackup := false
	if err = unix.Mkdirat(fd, backup, 0700); err == nil {
		createdBackup = true
	} else if !errors.Is(err, unix.EEXIST) {
		return err
	}
	bfd, err := unix.Openat(fd, backup, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(bfd)
	if createdBackup {
		if err = unix.Fchown(bfd, 0, 0); err != nil {
			return err
		}
		if err = unix.Fchmod(bfd, 0700); err != nil {
			return err
		}
		if err = unix.Fsync(fd); err != nil {
			return err
		}
	}
	var bs unix.Stat_t
	if unix.Fstat(bfd, &bs) != nil || bs.Uid != 0 || bs.Gid != 0 || bs.Mode&07777 != 0700 {
		return errors.New("Redis AOF 兼容修复备份目录身份无效")
	}
	if err = redisAOFWriteOnce(bfd, "redis.conf.before", raw); err != nil {
		return err
	}
	oldSHA, newSHA := sha256.Sum256(raw), sha256.Sum256(next)
	proof, _ := json.Marshal(map[string]any{"format": 1, "original_sha256": hex.EncodeToString(oldSHA[:]), "candidate_sha256": hex.EncodeToString(newSHA[:]), "credentials_unchanged": true, "data_files_unchanged": true})
	if err = redisAOFWriteOnce(bfd, "transition.json", append(proof, '\n')); err != nil {
		return err
	}
	return replaceRedisConfig(fd, before, legacy, next)
}

func openRedisConfigDirectory(directory string) (int, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" {
		return -1, errors.New("Redis 配置目录不可信")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(directory, "/"), "/") {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
		var metadata unix.Stat_t
		if unix.Fstat(fd, &metadata) != nil || metadata.Uid != 0 || metadata.Mode&0022 != 0 || metadata.Mode&07000 != 0 {
			unix.Close(fd)
			return -1, errors.New("Redis 配置目录不可信")
		}
	}
	return fd, nil
}

func replaceRedisConfig(dir int, before unix.Stat_t, original, next []byte) error {
	temp := ".redis-config-" + core.ID() + ".tmp"
	candidate, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0640)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dir, temp, 0)
	file := os.NewFile(uintptr(candidate), temp)
	if err = file.Chown(0, int(before.Gid)); err == nil {
		err = file.Chmod(0640)
	}
	if err == nil {
		_, err = file.Write(next)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	current, identity, err := redisAOFReadAt(dir, "redis.conf", 0640, &before.Gid)
	if err != nil || !redisAOFStatEqual(identity, before) || !bytes.Equal(current, original) {
		return errors.New("Redis 发布前原配置已变化")
	}
	if err = unix.Renameat(dir, temp, dir, "redis.conf"); err != nil {
		return err
	}
	return unix.Fsync(dir)
}
