package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"time"
)

func (s *Service) siteApplyHistoryDir() string {
	return filepath.Join(s.Config.StateDir, "site-apply-history")
}

func syncSiteApplyHistory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// Terminal receipt history outlives the bounded mutation queue. A lost ACK
// response must remain verifiable even if subsequent jobs prune that queue.
func (s *Service) siteApplyHistory(id string) (siteApplyRecord, error) {
	var v siteApplyRecord
	if !core.ValidID(id) {
		return v, errors.New("历史网站回执身份无效")
	}
	dir := s.siteApplyHistoryDir()
	if _, err := os.Lstat(dir); err != nil {
		return v, err
	}
	if err := ordinary(dir, true); err != nil {
		return v, err
	}
	path := filepath.Join(dir, id+".json")
	if err := ordinary(path, false); err != nil {
		return v, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return v, err
	}
	if st.Size() > 4*1024*1024 {
		return v, errors.New("历史网站回执超限")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return v, err
	}
	if json.Unmarshal(b, &v) != nil || v.ID != id || v.Request.AttemptID != id || !core.ValidID(v.JobID) || !core.ValidID(v.SiteID) || v.JobID != v.Request.JobID || v.SiteID != v.Request.Site.ID || v.RequestSHA != siteApplyHash(v.Request) || !validSiteApplyOperation(v.Request) || !v.Acknowledged || v.State != "succeeded" && v.State != "failed" || v.RecoveryID != "" && !core.ValidID(v.RecoveryID) {
		return v, errors.New("历史网站回执损坏，保留原确认状态")
	}
	if _, err = time.Parse(time.RFC3339Nano, v.CreatedAt); err != nil {
		return v, err
	}
	if _, err = time.Parse(time.RFC3339Nano, v.UpdatedAt); err != nil {
		return v, err
	}
	return v, nil
}

func (s *Service) retainSiteApplyHistory(v siteApplyRecord) error {
	if !v.Acknowledged || v.State != "succeeded" && v.State != "failed" {
		return errors.New("只允许保留已确认的网站终态回执")
	}
	dir := s.siteApplyHistoryDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := ordinary(dir, true); err != nil {
		return err
	}
	if old, err := s.siteApplyHistory(v.ID); err == nil {
		if old.RequestSHA != v.RequestSHA || core.SiteApplyReceiptSHA(siteApplyReceipt(old)) != core.SiteApplyReceiptSHA(siteApplyReceipt(v)) {
			return errors.New("网站已有不同的历史回执，拒绝覆盖")
		}
		return syncSiteApplyHistory(dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > 4*1024*1024 {
		return errors.New("历史网站回执超限")
	}
	f, err := os.CreateTemp(dir, ".panel-write-")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	// Link creates the complete record exclusively, without replacing foreign
	// history. Queue admission holds the same mutex throughout pruning.
	if err = os.Link(temp, filepath.Join(dir, v.ID+".json")); err != nil {
		return err
	}
	if err = syncSiteApplyHistory(dir); err != nil {
		return err
	}
	_, err = s.siteApplyHistory(v.ID)
	return err
}
