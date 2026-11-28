package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type siteApplyRecord struct {
	core.SiteApplyOperation
	Request      core.ApplyRequest `json:"request"`
	RequestSHA   string            `json:"request_sha256"`
	Acknowledged bool              `json:"acknowledged"`
	Recovery     bool              `json:"recovery,omitempty"`
}

type siteApplyBeforeWritesError struct{ error }

func siteApplyPending(state string) bool { return state == "queued" || state == "running" }
func (s *Service) siteApplyDir() string {
	return filepath.Join(s.Config.StateDir, "site-apply-operations")
}
func siteApplyHash(in core.ApplyRequest) string {
	return core.SiteApplyRequestSHA(in)
}

func validSiteApplyOperation(in core.ApplyRequest) bool {
	if in.Operation == "restore_archive" {
		return validRootArchiveRestoreRequest(in)
	}
	return in.ArchiveRestore == nil && (in.Operation == "" || in.Operation == "archive")
}

func siteApplyReceipt(v siteApplyRecord) core.SiteApplyOperation {
	out := v.SiteApplyOperation
	out.RequestSHA, out.Acknowledged = v.RequestSHA, v.Acknowledged
	return out
}

func readSiteApplyRecords(dir string) ([]siteApplyRecord, error) {
	entries, e := os.ReadDir(dir)
	if errors.Is(e, os.ErrNotExist) {
		return []siteApplyRecord{}, nil
	}
	if e != nil {
		return nil, e
	}
	if e = ordinary(dir, true); e != nil {
		return nil, e
	}
	if len(entries) > 1024 {
		return nil, errors.New("网站执行记录数量超限")
	}
	out := []siteApplyRecord{}
	for _, entry := range entries {
		p := filepath.Join(dir, entry.Name())
		if e = ordinary(p, false); e != nil {
			return nil, e
		}
		if strings.HasPrefix(entry.Name(), ".panel-write-") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !core.ValidID(id) || entry.Name() != id+".json" {
			return nil, errors.New("网站执行目录包含未知记录")
		}
		b, e := os.ReadFile(p)
		if e != nil {
			return nil, e
		}
		var v siteApplyRecord
		if e = json.Unmarshal(b, &v); e != nil {
			return nil, e
		}
		if v.ID != id || v.Request.AttemptID != id || v.JobID != v.Request.JobID || v.SiteID != v.Request.Site.ID || !core.ValidID(v.JobID) || !core.ValidID(v.SiteID) || v.RequestSHA != siteApplyHash(v.Request) || !validSiteApplyOperation(v.Request) {
			return nil, errors.New("网站执行记录身份或请求摘要损坏")
		}
		if _, e = time.Parse(time.RFC3339Nano, v.CreatedAt); e != nil {
			return nil, e
		}
		if _, e = time.Parse(time.RFC3339Nano, v.UpdatedAt); e != nil {
			return nil, e
		}
		switch v.State {
		case "queued", "running", "succeeded", "failed", "needs_attention":
		default:
			return nil, errors.New("网站执行记录状态损坏")
		}
		if v.RecoveryID != "" && !core.ValidID(v.RecoveryID) {
			return nil, errors.New("网站恢复身份损坏")
		}
		if v.Acknowledged && siteApplyPending(v.State) {
			return nil, errors.New("待执行的网站操作不能已确认")
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := time.Parse(time.RFC3339Nano, out[i].CreatedAt)
		b, _ := time.Parse(time.RFC3339Nano, out[j].CreatedAt)
		if a.Equal(b) {
			return out[i].ID < out[j].ID
		}
		return a.Before(b)
	})
	return out, nil
}

func (s *Service) saveSiteApply(v siteApplyRecord) error {
	dir := s.siteApplyDir()
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if e := ordinary(dir, true); e != nil {
		return e
	}
	v.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return atomicWrite(filepath.Join(dir, v.ID+".json"), b, 0600)
}

func (s *Service) StartSiteApplyOperations() error {
	s.siteApplyQueueMu.Lock()
	defer s.siteApplyQueueMu.Unlock()
	if s.siteApplyQueueStarted {
		return nil
	}
	items, e := readSiteApplyRecords(s.siteApplyDir())
	if e != nil {
		return e
	}
	for _, v := range items {
		if v.State == "running" {
			if found, recoveryErr := s.siteOperationRecoveryPending(v.Request); recoveryErr != nil {
				return recoveryErr
			} else if found {
				v.State = "queued"
				v.Recovery = true
				if e = s.saveSiteApply(v); e != nil {
					return e
				}
				continue
			}
			v.State = "needs_attention"
			v.Error = "执行器在网站操作完成前重启；尚未核对配置与进程，不能重复执行或报告成功。"
			v.Result = core.ApplyResult{Status: "needs_attention", Restored: false, Steps: v.Result.Steps}
			if e = s.saveSiteApply(v); e != nil {
				return e
			}
		}
	}
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	go s.siteApplyLoop()
	s.siteApplyQueueWake <- struct{}{}
	return nil
}

func (s *Service) enqueueSiteApply(in core.ApplyRequest) (core.SiteApplyOperation, error) {
	s.siteMutationAdmissionMu.Lock()
	defer s.siteMutationAdmissionMu.Unlock()
	if !core.ValidID(in.AttemptID) || !core.ValidID(in.JobID) || !core.ValidID(in.Site.ID) || !validSiteApplyOperation(in) {
		return core.SiteApplyOperation{}, errors.New("网站操作身份无效")
	}
	s.siteApplyQueueMu.Lock()
	defer s.siteApplyQueueMu.Unlock()
	if !s.siteApplyQueueStarted {
		return core.SiteApplyOperation{}, errors.New("网站后台执行尚未就绪")
	}
	items, e := readSiteApplyRecords(s.siteApplyDir())
	if e != nil {
		return core.SiteApplyOperation{}, e
	}
	for _, v := range items {
		if v.ID == in.AttemptID {
			if v.RequestSHA != siteApplyHash(in) {
				return core.SiteApplyOperation{}, errors.New("同一次网站操作不能提交不同请求")
			}
			return siteApplyReceipt(v), nil
		}
		if v.SiteID == in.Site.ID && (siteApplyPending(v.State) || v.State == "needs_attention") {
			return core.SiteApplyOperation{}, errors.New("该网站已有未完成或待核对操作，保留原记录")
		}
	}
	if old, err := s.siteApplyHistory(in.AttemptID); err == nil {
		if old.RequestSHA != siteApplyHash(in) {
			return core.SiteApplyOperation{}, errors.New("历史网站操作不能更换请求")
		}
		return siteApplyReceipt(old), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return core.SiteApplyOperation{}, err
	}
	for _, v := range items {
		if v.Request.Operation == "archive" && v.Request.Site.Settings.WebServer == "apache" && !v.Acknowledged {
			return core.SiteApplyOperation{}, siteApplyBeforeWritesError{errors.New("Apache 归档尚未完整确认，请先核对原任务")}
		}
	}
	// An unacknowledged ordinary restore can have already consumed a legacy
	// archive source. Do not admit a new writer or prune older evidence while
	// that lifecycle is still protected, even if its queue receipt is terminal.
	if e = s.siteArchiveRestoreGlobalGuard(in.AttemptID); e != nil {
		return core.SiteApplyOperation{}, siteApplyBeforeWritesError{e}
	}
	if e = s.phpWorkerMutationBusy(); e != nil {
		return core.SiteApplyOperation{}, siteApplyBeforeWritesError{e}
	}
	if e = s.phpWorkerSiteMutationGuard(in.Site.ID); e != nil {
		return core.SiteApplyOperation{}, siteApplyBeforeWritesError{e}
	}
	// Only acknowledged terminal records may be pruned: a Core crash before its
	// SQLite commit must still be able to consume the exact persisted receipt.
	completed := 0
	for _, v := range items {
		if v.Acknowledged && v.State != "needs_attention" {
			completed++
		}
	}
	removed := 0
	for _, v := range items {
		if completed < 128 {
			break
		}
		if !v.Acknowledged || v.State == "needs_attention" {
			continue
		}
		if e = s.retainSiteApplyHistory(v); e != nil {
			return core.SiteApplyOperation{}, e
		}
		if e = s.removeSiteWorkerTransaction(v.ID); e != nil {
			return core.SiteApplyOperation{}, e
		}
		if e = s.removeSiteArchiveTransaction(v.ID); e != nil {
			return core.SiteApplyOperation{}, e
		}
		if e = os.Remove(filepath.Join(s.siteApplyDir(), v.ID+".json")); e != nil {
			return core.SiteApplyOperation{}, e
		}
		completed--
		removed++
	}
	if len(items)-removed >= 1024 {
		return core.SiteApplyOperation{}, errors.New("网站执行记录已满，请核对未决任务")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "queued", CreatedAt: now, UpdatedAt: now}, Request: in, RequestSHA: siteApplyHash(in)}
	if e = s.saveSiteApply(v); e != nil {
		return core.SiteApplyOperation{}, e
	}
	select {
	case s.siteApplyQueueWake <- struct{}{}:
	default:
	}
	return siteApplyReceipt(v), nil
}

func (s *Service) siteApplyLoop() {
	for range s.siteApplyQueueWake {
		for {
			s.siteApplyQueueMu.Lock()
			items, e := readSiteApplyRecords(s.siteApplyDir())
			var next *siteApplyRecord
			if e == nil {
				for _, v := range items {
					if v.State == "queued" {
						copy := v
						next = &copy
						break
					}
				}
			}
			if next != nil {
				next.State = "running"
				e = s.saveSiteApply(*next)
			}
			s.siteApplyQueueMu.Unlock()
			if e != nil {
				log.Printf("site apply queue: %v", e)
				break
			}
			if next == nil {
				break
			}
			if next.Recovery {
				var found bool
				next.Result, e, found = s.recoverSiteOperation(next.Request)
				if !found {
					e = errors.New("网站恢复快照缺失，保留保护")
				}
			} else if next.Request.Operation == "archive" {
				next.Result, e = s.ArchiveSite(context.Background(), core.SiteArchiveRequest{AttemptID: next.ID, JobID: next.JobID, Site: next.Request.Site, Sites: next.Request.Sites})
			} else if next.Request.Operation == "restore_archive" {
				next.Result, e = s.restoreArchivedSite(context.Background(), next.Request)
			} else {
				next.Result, e = s.Apply(context.Background(), next.Request)
			}
			next.Recovery = false
			next.State = "succeeded"
			next.Error = ""
			if e != nil {
				next.State = "failed"
				next.Error = e.Error()
				if !next.Result.Restored {
					next.State = "needs_attention"
				}
			}
			s.siteApplyQueueMu.Lock()
			e = s.saveSiteApply(*next)
			s.siteApplyQueueMu.Unlock()
			if e != nil {
				log.Printf("site apply outcome %s not persisted: %v", next.ID, e)
				break
			}
		}
	}
}

func (s *Service) siteApplyGuard(siteID, ownAttempt string) error {
	s.siteApplyQueueMu.Lock()
	defer s.siteApplyQueueMu.Unlock()
	items, e := readSiteApplyRecords(s.siteApplyDir())
	if e != nil {
		return e
	}
	for _, v := range items {
		if v.SiteID == siteID && (siteApplyPending(v.State) || v.State == "needs_attention") && v.ID != ownAttempt {
			return errors.New("网站后台操作尚未完成或需要核对，请勿变更相关进程")
		}
	}
	return nil
}

func (s *Service) siteApplyOperation(id string) (core.SiteApplyOperation, error) {
	s.siteApplyQueueMu.Lock()
	defer s.siteApplyQueueMu.Unlock()
	items, e := readSiteApplyRecords(s.siteApplyDir())
	if e != nil {
		return core.SiteApplyOperation{}, e
	}
	for _, v := range items {
		if v.ID == id {
			if siteApplyRecoverable(v) {
				v.CanRecover, _ = s.siteOperationRecoveryPending(v.Request)
			}
			return siteApplyReceipt(v), nil
		}
	}
	if old, err := s.siteApplyHistory(id); err == nil {
		return siteApplyReceipt(old), nil
	}
	return core.SiteApplyOperation{}, fmt.Errorf("网站执行记录不存在")
}

// Explicit recovery only compensates a validated durable snapshot. It never
// replays the original website mutation or clears an unresolved guard by hand.
func siteApplyRecoverable(v siteApplyRecord) bool {
	return v.State == "needs_attention" || v.State == "succeeded" || v.State == "failed" && v.Result.Restored
}

func (s *Service) recoverSiteApply(id, jobID string, tokens ...string) (core.SiteApplyOperation, error) {
	recoveryID := core.Hash("legacy-recovery:" + id + ":" + jobID)[:32]
	if len(tokens) > 0 {
		recoveryID = tokens[0]
	}
	if !core.ValidID(id) || !core.ValidID(jobID) || !core.ValidID(recoveryID) {
		return core.SiteApplyOperation{}, errors.New("网站恢复身份无效")
	}
	s.siteMutationAdmissionMu.Lock()
	defer s.siteMutationAdmissionMu.Unlock()
	s.siteApplyQueueMu.Lock()
	defer s.siteApplyQueueMu.Unlock()
	if !s.siteApplyQueueStarted {
		return core.SiteApplyOperation{}, errors.New("网站后台执行尚未就绪")
	}
	items, e := readSiteApplyRecords(s.siteApplyDir())
	if e != nil {
		return core.SiteApplyOperation{}, e
	}
	for _, v := range items {
		if v.ID != id || v.JobID != jobID {
			continue
		}
		if v.RecoveryID == recoveryID {
			return siteApplyReceipt(v), nil
		}
		if v.Request.Operation == "restore_archive" && v.Acknowledged {
			return siteApplyReceipt(v), errors.New("归档恢复已完成确认，不能恢复旧生命周期")
		}
		if !siteApplyRecoverable(v) {
			return siteApplyReceipt(v), errors.New("网站操作尚在执行，不能创建另一恢复请求")
		}
		for _, other := range items {
			if other.ID != id && other.SiteID == v.SiteID && siteApplyPending(other.State) {
				return siteApplyReceipt(v), errors.New("网站已有其他待执行操作，请先核对")
			}
		}
		if found, err := s.siteOperationRecoveryPending(v.Request); err != nil || !found {
			return siteApplyReceipt(v), errors.Join(err, errors.New("完整恢复快照缺失或无效，保留原保护"))
		}
		v.State, v.Recovery, v.Acknowledged = "queued", true, false
		v.RecoveryID = recoveryID
		v.CanRecover = false
		v.Error = ""
		if e = s.saveSiteApply(v); e != nil {
			return siteApplyReceipt(v), e
		}
		select {
		case s.siteApplyQueueWake <- struct{}{}:
		default:
		}
		return siteApplyReceipt(v), nil
	}
	return core.SiteApplyOperation{}, errors.New("网站执行记录身份不匹配")
}

func (s *Service) ackSiteApply(id, jobID string, expected ...core.SiteApplyAcknowledgement) (core.SiteApplyOperation, error) {
	s.siteApplyQueueMu.Lock()
	defer s.siteApplyQueueMu.Unlock()
	items, e := readSiteApplyRecords(s.siteApplyDir())
	if e != nil {
		return core.SiteApplyOperation{}, e
	}
	for _, v := range items {
		if v.ID == id && v.JobID == jobID {
			if siteApplyPending(v.State) {
				return siteApplyReceipt(v), errors.New("网站操作尚未结束")
			}
			if len(expected) > 0 {
				if len(expected) != 1 {
					return siteApplyReceipt(v), errors.New("网站确认输入重复")
				}
				if e = core.ValidateSiteApplyAcknowledgement(expected[0], siteApplyReceipt(v)); e != nil {
					return siteApplyReceipt(v), e
				}
			}
			if v.Request.Operation == "restore_archive" {
				if len(expected) != 1 {
					return siteApplyReceipt(v), errors.New("归档恢复必须确认完整持久终态，不能只提交任务 ID")
				}
				if e = s.ackArchiveRestore(v, expected[0]); e != nil {
					return siteApplyReceipt(v), e
				}
			}
			if v.Request.Operation == "archive" && v.Request.Site.Settings.WebServer == "apache" {
				if len(expected) != 1 {
					return siteApplyReceipt(v), errors.New("Apache 归档必须确认完整持久终态，不能只提交任务 ID")
				}
				if !v.Acknowledged {
					if e = s.ackApacheArchiveReadOnly(v); e != nil {
						return siteApplyReceipt(v), e
					}
				}
			}
			v.Acknowledged = true
			return siteApplyReceipt(v), s.saveSiteApply(v)
		}
	}
	if old, err := s.siteApplyHistory(id); err == nil && old.JobID == jobID {
		if (old.Request.Operation == "restore_archive" || old.Request.Operation == "archive" && old.Request.Site.Settings.WebServer == "apache") && len(expected) != 1 {
			return siteApplyReceipt(old), errors.New("归档恢复历史必须确认完整持久终态")
		}
		if len(expected) > 0 {
			if len(expected) != 1 {
				return siteApplyReceipt(old), errors.New("网站确认输入重复")
			}
			if err = core.ValidateSiteApplyAcknowledgement(expected[0], siteApplyReceipt(old)); err != nil {
				return siteApplyReceipt(old), err
			}
		}
		return siteApplyReceipt(old), nil
	}
	return core.SiteApplyOperation{}, errors.New("网站执行记录身份不匹配")
}

func (s *Service) siteApplyOperationRoutes(m *http.ServeMux) {
	base := "/v1/site-apply-operations"
	m.HandleFunc("POST "+base, func(w http.ResponseWriter, r *http.Request) {
		var in core.ApplyRequest
		if !readJSON(w, r, &in) {
			return
		}
		v, e := s.enqueueSiteApply(in)
		if e != nil {
			// Rejections have performed no site writes. A conflicting prior operation
			// can nevertheless have changed it, so never promise Restored for those.
			restored := false
			var beforeWrites siteApplyBeforeWritesError
			if errors.As(e, &beforeWrites) && in.Operation != "restore_archive" {
				restored = true
			}
			respond(w, 409, core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "rejected", Error: e.Error(), Result: core.ApplyResult{Restored: restored}})
			return
		}
		respond(w, 202, v)
	})
	m.HandleFunc("GET "+base+"/{operation}", func(w http.ResponseWriter, r *http.Request) {
		v, e := s.siteApplyOperation(r.PathValue("operation"))
		if e != nil {
			respond(w, 404, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 200, v)
	})
	m.HandleFunc("POST "+base+"/{operation}/ack", func(w http.ResponseWriter, r *http.Request) {
		var in core.SiteApplyAcknowledgement
		if !readJSON(w, r, &in) {
			return
		}
		var expected []core.SiteApplyAcknowledgement
		if in.SiteID != "" || in.RequestSHA != "" || in.ReceiptSHA != "" || in.State != "" || in.RecoveryID != "" {
			expected = append(expected, in)
		}
		v, e := s.ackSiteApply(r.PathValue("operation"), in.JobID, expected...)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 200, v)
	})
	m.HandleFunc("POST "+base+"/{operation}/recover", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			JobID      string `json:"job_id"`
			RecoveryID string `json:"recovery_id"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		var tokens []string
		if in.RecoveryID != "" {
			tokens = []string{in.RecoveryID}
		}
		v, e := s.recoverSiteApply(r.PathValue("operation"), in.JobID, tokens...)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 202, v)
	})
}
