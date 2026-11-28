package core

import (
	"database/sql"
	"errors"
)

// CurrentMonitorPoint uses the newest actual row, including a failed row. A
// day/week chart bucket's mean is not the current server value, and a failure
// must not silently show an older successful row as current.
func (s *Store) CurrentMonitorPoint() (*MonitorHistoryPoint, error) {
	var point MonitorHistoryPoint
	var state string
	var cpu, user, system, tcp, memory, disk, rx, tx, load, read, write, used, total, available, diskUsed, diskTotal, ioPercent, netPercent sql.NullFloat64
	err := s.DB.QueryRow(`SELECT sampled_at,state,cpu_percent,cpu_user_percent,cpu_system_percent,tcp_connections,memory_percent,disk_percent,network_rx_rate,network_tx_rate,load_1,disk_read_rate,disk_write_rate,memory_used,memory_total,memory_total-memory_used,disk_used,disk_total,disk_io_percent,network_percent FROM monitor_samples ORDER BY sampled_at DESC,id DESC LIMIT 1`).Scan(&point.SampledAt, &state, &cpu, &user, &system, &tcp, &memory, &disk, &rx, &tx, &load, &read, &write, &used, &total, &available, &diskUsed, &diskTotal, &ioPercent, &netPercent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	point.Samples = 1
	if state != "ok" {
		point.Failures = 1
		return &point, nil
	}
	fields := []struct {
		raw    sql.NullFloat64
		target **float64
	}{
		{cpu, &point.CPUPercent}, {user, &point.CPUUserPercent}, {system, &point.CPUSystemPercent}, {tcp, &point.TCPConnections},
		{memory, &point.MemoryPercent}, {disk, &point.DiskPercent}, {rx, &point.RXRate}, {tx, &point.TXRate}, {load, &point.Load1},
		{read, &point.DiskReadRate}, {write, &point.DiskWriteRate}, {used, &point.MemoryUsed}, {total, &point.MemoryTotal},
		{available, &point.MemoryAvailable}, {diskUsed, &point.DiskUsed}, {diskTotal, &point.DiskTotal},
		{ioPercent, &point.DiskIOPercent}, {netPercent, &point.NetworkPercent},
	}
	for _, field := range fields {
		if field.raw.Valid {
			*field.target = nullable(field.raw.Float64)
		}
	}
	return &point, nil
}
