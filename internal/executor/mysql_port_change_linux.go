//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"

	"local/panel/internal/core"
)

func readMySQLPortManifest(server core.DatabaseServer) (mysqlManifest, error) {
	var manifest mysqlManifest
	dir, err := openManagedMySQLConfig(server.ID)
	if err != nil {
		return manifest, err
	}
	defer dir.Close()
	if err = readPrivateMySQLJSONAt(dir, "instance.json", 4096, &manifest); err != nil {
		return manifest, err
	}
	observed := manifest.Server
	if !manifest.Ready || !core.ValidDatabaseServer(observed) ||
		observed.ID != server.ID || observed.ReleaseID != server.ReleaseID ||
		observed.Name != server.Name || observed.CreatedAt != server.CreatedAt ||
		manifest.LastPortJobID != "" && !core.ValidID(manifest.LastPortJobID) {
		return mysqlManifest{}, errors.New("原 MySQL 实例身份无法核对")
	}
	return manifest, nil
}

// A port change commits one private manifest. The service consumes the new
// value when it starts. Existing my.cnf directives, data and sockets stay intact.
func changeStoppedMySQLPort(ctx context.Context, op core.DatabaseOperation) (int, error) {
	if !op.ValidPortChange() || !core.ValidID(op.JobID) {
		return 0, errors.New("MySQL 端口修改任务无效")
	}
	manifest, err := readMySQLPortManifest(op.Server)
	if err != nil {
		return 0, err
	}
	if manifest.LastPortJobID == op.JobID && manifest.Server.Port == op.NewPort {
		return op.NewPort, verifyMySQLInstanceStopped(ctx, RunCommand, mysqlUnit(op.Server.ID))
	}
	if manifest.Server.Port != op.Server.Port {
		return 0, errors.New("实际实例端口已变化")
	}
	unit := mysqlUnit(op.Server.ID)
	if err = verifyMySQLInstanceStopped(ctx, RunCommand, unit); err != nil {
		return op.Server.Port, err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", op.NewPort))
	if err != nil {
		return op.Server.Port, errors.New("选定端口在本机已占用")
	}
	defer listener.Close()
	if err = ctx.Err(); err != nil {
		return op.Server.Port, err
	}
	manifest.Server.Port, manifest.LastPortJobID = op.NewPort, op.JobID
	if err = writeJSON(filepath.Join(mysqlConfig(op.Server.ID), "instance.json"), manifest); err != nil {
		return 0, fmt.Errorf("新端口写入结果待核对: %w", err)
	}
	saved, err := readMySQLPortManifest(op.Server)
	if err != nil || saved.Server.Port != op.NewPort || saved.LastPortJobID != op.JobID {
		return 0, errors.New("新端口写入后未能确认原任务")
	}
	return op.NewPort, nil
}

// Called only after a non-running worker has been observed. The original job
// ID and persisted port identify a committed change even after a lost response.
func observeInterruptedMySQLPortChange(ctx context.Context, op core.DatabaseOperation, result core.DatabaseResult) core.DatabaseResult {
	manifest, err := readMySQLPortManifest(op.Server)
	if err != nil {
		return result
	}
	if manifest.LastPortJobID == op.JobID && manifest.Server.Port == op.NewPort {
		if err = verifyMySQLInstanceStopped(ctx, RunCommand, mysqlUnit(op.Server.ID)); err == nil {
			result.State, result.Error = "succeeded", ""
			result.ServerStatus, result.ServerPort = "stopped", op.NewPort
		}
	} else if manifest.Server.Port == op.Server.Port {
		result.ServerPort = op.Server.Port
	}
	return result
}
