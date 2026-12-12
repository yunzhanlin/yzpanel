package core

import (
	"context"
)

const dailyReportRejectedLoginKey = "panel_login_denied_24h"
const dailyReportRegisteredBackupsKey = "registered_backups_24h"

const dailyReportLoginSQL = `SELECT count(*) FROM login_events
WHERE result IN ('denied','rate_limited')
  AND julianday(created_at)>julianday(?1) AND julianday(created_at)<=julianday(?2)`

// All four registries count retained completed artifacts. Scheduled MariaDB
// backups already enter the shared registry, so reading the schedule table
// as well would count the same backup twice.
const dailyReportBackupsSQL = `SELECT
 (SELECT count(*) FROM system_backups WHERE julianday(created_at)>julianday(?1) AND julianday(created_at)<=julianday(?2)) +
 (SELECT count(*) FROM site_backups WHERE julianday(created_at)>julianday(?1) AND julianday(created_at)<=julianday(?2)) +
 (SELECT count(*) FROM mysql_backups WHERE julianday(created_at)>julianday(?1) AND julianday(created_at)<=julianday(?2)) +
 (SELECT count(*) FROM mariadb_registered_backups WHERE julianday(created_at)>julianday(?1) AND julianday(created_at)<=julianday(?2))`

func (s *Store) readDailyReportOperations(ctx context.Context, from, to string, report map[string]any) {
	for _, source := range []struct{ key, query, notice string }{
		{dailyReportRejectedLoginKey, dailyReportLoginSQL, "面板登录拒绝和限速记录无法核对"},
		{dailyReportRegisteredBackupsKey, dailyReportBackupsSQL, "已登记的备份记录无法核对"},
	} {
		var count int
		if err := s.DB.QueryRowContext(ctx, source.query, from, to).Scan(&count); err == nil {
			report[source.key] = count
		} else {
			report[source.key+"_error"] = source.notice
		}
	}
}
