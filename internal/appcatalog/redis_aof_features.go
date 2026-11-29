package appcatalog

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
)

const RedisAOFReplayFeature = "redis-aof-transaction-replay-v1"
const RedisAOFReplayPackageVersion = "8.2.11-compat3"

func validateRedisAOFRequirement(m Manifest, available func(string) bool) (bool, error) {
	required := false
	for _, f := range m.RequiredPanelFeatures {
		required = required || f == RedisAOFReplayFeature
	}
	newer := false
	historical := m.Version == "8.2.11" || m.Version == "8.2.11-compat1" || m.Version == "8.2.11-compat2"
	if m.ID == "redis" {
		base, _, _ := strings.Cut(m.Version, "-")
		comparison, valid := CompareVersions(base, "8.2.11")
		newer = !valid || comparison > 0 || comparison == 0 && !historical
	}
	newer = newer || m.Delivery.Target == "redis-8.2.11" && (m.ID != "redis" || !historical)
	if !required && !newer {
		return false, nil
	}
	if m.ID != "redis" || m.Version != RedisAOFReplayPackageVersion || m.Delivery.Provider != "runtime" || m.Delivery.Target != "redis-8.2.11" || m.Delivery.ManageRoute != "databases" || len(m.RequiredPanelFeatures) != 1 || m.RequiredPanelFeatures[0] != RedisAOFReplayFeature {
		return true, errors.New("Redis AOF 事务恢复应用包须绑定固定版本、运行时和已修复的实例配置处理器")
	}
	if available == nil || !available(RedisAOFReplayFeature) {
		return true, fmt.Errorf("面板处理器不支持 %s；请先升级面板，未安装或更新应用", RedisAOFReplayFeature)
	}
	return true, nil
}

func redisAOFProgrammeFeature(feature string) bool {
	return feature == RedisAOFReplayFeature && runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
}
