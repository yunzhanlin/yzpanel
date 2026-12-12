package core

import "net/http"

func PHPSessionRedisInstance(settings *PHPSettings) string {
	if settings == nil || settings.RedisSessionInstance == nil {
		return ""
	}
	return *settings.RedisSessionInstance
}

func (a *Server) checkPHPSessionRedisChange(w http.ResponseWriter, actor identity, old, draft *PHPSettings) bool {
	candidate := keepOptionalPHPSitePolicies(old, draft)
	if PHPSessionRedisInstance(old) == PHPSessionRedisInstance(candidate) {
		return true
	}
	access, err := a.Store.UserAccess(actor.ID)
	if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
		fail(w, http.StatusForbidden, "只有完整管理员可以变更 PHP 会话存储")
		return false
	}
	return true
}
