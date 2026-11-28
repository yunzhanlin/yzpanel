package core

import "testing"

func TestSystemBackupHistoryFormatRegistrationAndLegacyCompatibility(t *testing.T) {
	s := testStore(t)
	for _, format := range []string{"panel-backup-v1", "panel-backup-v2"} {
		b := SystemBackup{ID: ID(), Format: format, Bytes: 1024, SHA256: Hash(format), Files: 3, Schema: 66, Arch: "amd64", CreatedAt: Now()}
		if e := s.RecordSystemBackup(b, "history-format"); e != nil {
			t.Fatal(format, e)
		}
		got, e := s.SystemBackup(b.ID)
		if e != nil || got != b {
			t.Fatal("format or identity lost", got, e)
		}
	}
	for _, format := range []string{"", "panel-backup-v0", "panel-backup-v3", "panel-backup-v2-extra"} {
		if ValidSystemBackupFormat(format) {
			t.Fatal("unknown format accepted", format)
		}
		if e := s.RecordSystemBackup(SystemBackup{ID: ID(), Format: format, Bytes: 1, SHA256: Hash(format), Files: 2, Schema: 66}, "history-format"); e == nil {
			t.Fatal("unknown format stored")
		}
	}
	rows, e := s.SystemBackups()
	if e != nil || len(rows) != 2 {
		t.Fatal("invalid format changed registry", rows, e)
	}
}

func TestSystemBackupHistoryV2RemoteQueueKeepsFormat(t *testing.T) {
	s, r, b := systemCopyFixture(t)
	b.ID = ID()
	b.Format = "panel-backup-v2"
	if e := s.RecordSystemBackup(b, "history-format"); e != nil {
		t.Fatal(e)
	}
	q, e := s.QueueRemoteCopy(r.ID, "system", b.ID, "history-format")
	if e != nil || q.ArtifactID != b.ID || q.Bytes != b.Bytes || q.SHA256 != b.SHA256 {
		t.Fatal(q, e)
	}
	stored, e := s.SystemBackup(q.ArtifactID)
	if e != nil || stored != b {
		t.Fatal("v2 artifact downgraded", stored, e)
	}
}
