//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type mysqlRestoreQuery func(context.Context, string) (string, error)

func validMySQLRestoreEventState(s string) bool {
	return s == "ON" || s == "OFF" || s == "DISABLED"
}

func inspectMySQLRestoreEventState(ctx context.Context, query mysqlRestoreQuery) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	state, err := query(ctx, "SELECT @@GLOBAL.event_scheduler;\n")
	if err != nil {
		return "", err
	}
	if !validMySQLRestoreEventState(state) {
		return "", errors.New("无法核对实例的原事件调度状态")
	}
	return state, nil
}

// MySQL 8.0/8.4 event workers keep COM_CONNECT while executing, including when
// their current actor is root/a definer and Performance Schema is disabled.
// Count ALL Connect threads: this may conservatively wait on an unrelated
// connection, but must not guess ownership from USER, schema or INFO and miss a
// cross-schema writer. We wait; this function never kills a thread.
func observeMySQLRestoreEventDrain(ctx context.Context, query mysqlRestoreQuery, quiet string) (bool, error) {
	if quiet != "OFF" && quiet != "DISABLED" {
		return false, errors.New("事件排空状态无效")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	raw, err := query(ctx, "SELECT @@GLOBAL.event_scheduler,(SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE COMMAND='Connect');\n")
	if err != nil {
		return false, err
	}
	parts := strings.Split(raw, "\t")
	if len(parts) != 2 || parts[0] != quiet {
		return false, errors.New("恢复期间的事件调度状态已变化，未确认可替换数据")
	}
	count, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || strconv.FormatUint(count, 10) != parts[1] {
		return false, errors.New("无法完整核对正在执行的实例内部连接")
	}
	return count == 0, nil
}

// The normal restore caller must durably save its original scheduler state in
// the original-job recovery guard BEFORE this first mutation, and retain the
// instance lock until commit/rollback. Explicit UI confirmation must cover the
// temporary pause of every database's events in this instance. No event DDL,
// DEFINER, time zone or status is rewritten. Independent recovery restores the
// saved state only after the data/access decision; failure here never means SQL
// replacement may begin.
func pauseAndDrainMySQLRestoreEvents(ctx context.Context, query mysqlRestoreQuery, original string) error {
	if !validMySQLRestoreEventState(original) {
		return errors.New("缺少可恢复的原事件调度状态")
	}
	actual, err := inspectMySQLRestoreEventState(ctx, query)
	if err != nil {
		return err
	}
	quiet := "OFF"
	if original == "DISABLED" {
		quiet = "DISABLED"
	}
	if actual != original && actual != quiet {
		return errors.New("原事件调度状态已被其他操作改变，未暂停或替换数据")
	}
	if actual == "ON" {
		if _, err = query(ctx, "SET GLOBAL event_scheduler=OFF;\n"); err != nil {
			return err
		}
	}
	// A bounded wait is distinct from a job failure/retry decision. A caller
	// whose result is unknown must inspect the same durable guard, never replay.
	wait, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		quietNow, err := observeMySQLRestoreEventDrain(wait, query, quiet)
		if err != nil {
			return fmt.Errorf("尚未确认事件执行线程已退出，未替换数据：%w", err)
		}
		if quietNow {
			return nil
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("等待事件执行完成超时，未替换数据：%w", wait.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func restoreMySQLRestoreEventState(ctx context.Context, query mysqlRestoreQuery, original string) error {
	if !validMySQLRestoreEventState(original) {
		return errors.New("原事件调度状态无效，未猜测恢复值")
	}
	actual, err := inspectMySQLRestoreEventState(ctx, query)
	if err != nil {
		return err
	}
	if actual == original {
		return nil
	}
	// Only the ON -> OFF pause owned by this guard may be undone. An owner who
	// started a formerly OFF scheduler is not silently overridden here.
	if original != "ON" || actual != "OFF" {
		return errors.New("事件调度状态超出原恢复记录，未覆盖当前设置")
	}
	if _, err = query(ctx, "SET GLOBAL event_scheduler=ON;\n"); err != nil {
		return err
	}
	actual, err = inspectMySQLRestoreEventState(ctx, query)
	if err != nil {
		return err
	}
	if actual != original {
		return errors.New("原事件调度状态尚未恢复")
	}
	return nil
}
