package core

import (
	"math"
	"strconv"
	"strings"
)

const platformLoadAverageMax = 1e6

func platformLoadWindow(metric string) int {
	switch metric {
	case "load_1":
		return 0
	case "load_5":
		return 1
	case "load_15":
		return 2
	default:
		return -1
	}
}

// The existing health protocol reports the three Linux load averages in
// order and independently includes the one-minute value as a number. Require
// the two forms to agree before using any window.
func platformHealthLoadAverage(health map[string]any, window int) (float64, bool) {
	text, ok := health["load"].(string)
	if !ok || window < 0 || window >= 3 {
		return 0, false
	}
	parts := strings.Split(text, " / ")
	if len(parts) != 3 {
		return 0, false
	}
	var values [3]float64
	for i, part := range parts {
		n, err := strconv.ParseFloat(part, 64)
		if err != nil || math.IsNaN(n) || n < 0 || n > platformLoadAverageMax {
			return 0, false
		}
		values[i] = n
	}
	oneMinute, ok := health["load_1"].(float64)
	return values[window], ok && values[0] == oneMinute
}

func platformResourceThresholdBounds(metric string) (minimum, maximum float64) {
	if platformLoadWindow(metric) >= 0 {
		return .01, platformLoadAverageMax
	}
	switch metric {
	case "cpu", "memory", "disk", "swap":
		return 1, 100
	default:
		return 0, 0
	}
}

func (s *Store) migratePlatformResourceMetrics() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS platform_resource_load_schema(
		singleton INTEGER PRIMARY KEY CHECK(singleton=1));
	CREATE TABLE IF NOT EXISTS platform_resource_swap_schema(
		singleton INTEGER PRIMARY KEY CHECK(singleton=1))`); err != nil {
		return err
	}
	var migrated bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM platform_resource_swap_schema WHERE singleton=1)`).Scan(&migrated); err != nil {
		return err
	}
	if migrated {
		return tx.Commit()
	}
	// SQLite cannot alter a CHECK constraint in place. Carry every column,
	// including the current sample and alert streaks, in one transaction.
	_, err = tx.Exec(`
CREATE TABLE platform_resource_rules_v3(
 id TEXT NOT NULL,installation_id TEXT NOT NULL,host_id TEXT NOT NULL,host_sha TEXT NOT NULL,
 metric TEXT NOT NULL CHECK(metric IN ('cpu','memory','disk','swap','load_1','load_5','load_15')),
 threshold REAL NOT NULL CHECK(
  (metric IN ('cpu','memory','disk','swap') AND threshold BETWEEN 1 AND 100) OR
  (metric IN ('load_1','load_5','load_15') AND threshold BETWEEN 0.01 AND 1000000)),
 hold_seconds INTEGER NOT NULL CHECK(hold_seconds BETWEEN 30 AND 3600),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),revision INTEGER NOT NULL CHECK(revision>0),
 observed_value REAL,sampled_at INTEGER NOT NULL DEFAULT 0,observed_at INTEGER NOT NULL DEFAULT 0,
 above_since INTEGER NOT NULL DEFAULT 0,clear_since INTEGER NOT NULL DEFAULT 0,above_peak REAL NOT NULL DEFAULT 0,
 PRIMARY KEY(installation_id,host_id,metric));
INSERT INTO platform_resource_rules_v3(
 id,installation_id,host_id,host_sha,metric,threshold,hold_seconds,enabled,revision,
 observed_value,sampled_at,observed_at,above_since,clear_since,above_peak)
SELECT id,installation_id,host_id,host_sha,metric,threshold,hold_seconds,enabled,revision,
 observed_value,sampled_at,observed_at,above_since,clear_since,above_peak
FROM platform_resource_rules;
DROP TABLE platform_resource_rules;
ALTER TABLE platform_resource_rules_v3 RENAME TO platform_resource_rules;
INSERT OR IGNORE INTO platform_resource_load_schema(singleton) VALUES(1);
INSERT INTO platform_resource_swap_schema(singleton) VALUES(1);`)
	if err != nil {
		return err
	}
	return tx.Commit()
}
