//go:build linux

package executor

import (
	"os/exec"
	"strings"
	"testing"
)

// Actual installed upstream matcher, without constructing a Journal Reader,
// Jail/actions or starting a thread. These are component vectors, not SSH or
// native-service acceptance. The separate owned journey supplies real logs.
func TestIntrusionJournalTimeGuardOriginalEpochsAndScope(t *testing.T) {
	code := "__name__='panel_journal_component'\n" + intrusionJournalTimeGuardScript + `
from fail2ban.server.filter import Filter
from fail2ban.server.filtersystemd import FilterSystemd
from fail2ban.server.mytime import MyTime
import json, types
base = Filter.processLine
identity = install_journal_time_policy()
assert identity['policy'] == 'original-journal-timestamp-v1'
assert Filter.processLine is base and FilterSystemd.processLine is not base
def instance(name='sshd', systemd=True):
    value = object.__new__(FilterSystemd) if systemd else Filter.__new__(Filter)
    Filter.__init__(value, types.SimpleNamespace(name=name))
    value.setUseDns('no')
    value.addFailRegex(r'^Invalid user .* from <HOST> port \d+$')
    value.setFindTime(300)
    return value
line = ('', '', 'Invalid user example from 192.0.2.15 port 12345')
f = instance()
assert f.inOperation is True and f.checkFindTime is True
old = MyTime.time() - 301
assert f.processLine(line, old) == [] and f.inOperation is True
delayed = MyTime.time() - 120
rows = f.processLine(line, delayed)
assert len(rows) == 1 and rows[0][2] == delayed and f.inOperation is True
fresh = MyTime.time() - 1
assert f.processLine(line, fresh)[0][2] == fresh
f.inOperation = False
assert f.processLine(line, fresh)[0][2] == fresh and f.inOperation is False
f.inOperation = True
for value in (None, True, 'now', float('nan'), float('inf'), -1, MyTime.time()+3600):
    try: f.processLine(line, value)
    except ValueError: pass
    else: raise AssertionError('invalid/future time accepted')
    assert f.inOperation is True and f.checkFindTime is True
original = f.findFailure
def fail(*args, **kwargs): raise RuntimeError('original matcher error')
f.findFailure = fail
try: f.processLine(line, fresh)
except RuntimeError: pass
else: raise AssertionError('original error hidden')
assert f.inOperation is True and f.checkFindTime is True
f.findFailure = original
for value in ([*line], ('short',), ('', '', 123)):
    try: f.processLine(value, fresh)
    except ValueError: pass
    else: raise AssertionError('invalid journal tuple accepted')
status = journal_time_policy_status(f)
assert status['stale'] == 1 and status['accepted'] == 3 and status['future'] == 1 and status['invalid'] == 9 and status['healthy'] is False
for other in (instance('other'), instance(systemd=False)):
    rows = other.processLine(line, old)
    assert len(rows) == 1 and rows[0][2] > old + 200
assert Filter.processLine is base
try: install_journal_time_policy()
except ValueError: pass
else: raise AssertionError('second installation replaced existing policy')
print(json.dumps({'passed':True,'original_timestamp_preserved':True,'obsolete_ignored_without_retime':True,'future_and_invalid_not_retimed':True,'findtime_kept':True,'mode_restored_after_error':True,'other_jail_and_file_backend_unchanged':True,'status':status}))
`
	raw, err := exec.Command("/usr/bin/python3", "-I", "-B", "-c", code).CombinedOutput()
	if err != nil || !strings.Contains(string(raw), `"passed": true`) {
		t.Fatal("installed matcher policy", err, string(raw))
	}
}

func TestIntrusionJournalTimeGuardRejectsUnknownSourceAndCallerOptions(t *testing.T) {
	for _, body := range []string{
		`_EXPECTED['filter.py'] = '0'*64
try: install_journal_time_policy()
except ValueError: pass
else: raise AssertionError('unqualified source loaded')`,
		`import sys
sys.argv = ['guard', '--caller-option']
try: start_managed_server()
except ValueError: pass
else: raise AssertionError('caller launched native server')`,
	} {
		raw, err := exec.Command("/usr/bin/python3", "-I", "-B", "-c", "__name__='panel_journal_component'\n"+intrusionJournalTimeGuardScript+"\n"+body).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(raw))
		}
	}
}
