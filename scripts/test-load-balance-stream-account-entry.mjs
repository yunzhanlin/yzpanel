import {readLegacyContractFile} from './historical-contract-file.mjs';
import test from'node:test';import assert from'node:assert/strict';import fs from'node:fs';
import {createHash} from 'node:crypto';
import {beforeLoadBalanceStreamBuild} from './release-build-baseline.mjs';
const main=readLegacyContractFile(new URL('../cmd/executor/main.go',import.meta.url),'utf8'),unit=readLegacyContractFile(new URL('../dev/panel-lbstream-account-create@.service',import.meta.url),'utf8');
test('build baseline cannot hide removed gates, missing source binding or unknown changes',()=>{
 const text=readLegacyContractFile(new URL('../packaging/build-release.sh',import.meta.url),'utf8');
 const digest=v=>createHash('sha256').update(v).digest('hex');
 const baseline=beforeLoadBalanceStreamBuild(text);
 assert.equal(digest(baseline),'af902f50fc54ec540a221761930cecadd721fad248e31de3de456955a9c7e681');
 for(const required of ['APP_CHANNEL="${3:-stable}"', 'APP_CHANNEL" != stable && "$APP_CHANNEL" != candidate', '"$VERSION" != *candidate*', 'PROGRAMME_INPUTS_SHA=', 'PANEL_LDFLAGS=', 'scripts/test-load-balance-stream.mjs', 'scripts/test-load-balance-stream-account-entry.mjs', 'go test -c -ldflags="$EXECUTOR_LDFLAGS"', 'go build -trimpath -buildvcs=false -ldflags="$EXECUTOR_LDFLAGS"', 'go build -trimpath -buildvcs=false -ldflags="$PANEL_RELEASE_LDFLAGS"']){
  assert(text.includes(required),'mutation input must exist: '+required);
  assert.throws(()=>beforeLoadBalanceStreamBuild(text.replace(required,'REMOVED')));
 }
 for(const changed of [text.replace(' -buildvcs=false',''),text.replace(' -buildvcs=false',' -buildvcs=true'),text.replace(' -buildvcs=false',' -buildvcs=false -buildvcs=false')])assert.throws(()=>beforeLoadBalanceStreamBuild(changed));
 assert.throws(()=>beforeLoadBalanceStreamBuild(text.replace('go vet ./...','true')),/integrated source hunk/);
 const nfsGate='(cd "$BUILD_ROOT" && /opt/homebrew/bin/node --test scripts/test-nfs-report-scope.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"\n';
 assert.equal(text.split(nfsGate).length,2);
 for(const changed of [text.replace(nfsGate,''),text.replace(nfsGate,nfsGate+nfsGate),text.replace(nfsGate,nfsGate.replace('--test','--check')),text.replace(nfsGate,nfsGate.replace('test-nfs-report-scope.mjs','test-module-state.mjs'))])assert.throws(()=>beforeLoadBalanceStreamBuild(changed));
 for (const required of ['"$BUILD_ROOT/packaging/fresh-ssh-policy.py"', '"$BUILD_ROOT/packaging/backup-directories.py"', 'fresh-ssh-policy.py native-build-directories.py backup-directories.py release-file-modes.py', "<<'PY_CHECK_INSTALLER_HELPERS'", 'value.st_nlink != 1', 'helpers <= staged_helpers', "print('packaged installer helpers verified: '"]) {
  assert(text.includes(required),'mutation input must exist: '+required);
  assert.throws(()=>beforeLoadBalanceStreamBuild(text.replace(required,'REMOVED')));
 }
 for (const required of ['./internal/upgraderead', '$NAME.upgraderead-tests.sha256', '$STAGE/upgraderead-tests']) {
  assert(text.includes(required),'mutation input must exist: '+required);
  assert.throws(()=>beforeLoadBalanceStreamBuild(text.replace(required,'REMOVED')));
 }
});
test('fixed account CLI rejects aliases and mixed arguments before dispatch',()=>{
 assert(main.includes('flag.String("load-balance-stream-account-job", ""'));
 const begin=main.indexOf('if lbStreamAccountEntry {'),end=main.indexOf('memcachedUnixAccountEntry := false');assert(begin>0&&end>begin);const entry=main.slice(begin,end);
 assert(entry.includes('len(os.Args) != 2 || os.Args[1] != "--load-balance-stream-account-job="+*lbStreamAccountJob'));
 assert(entry.includes('executor.RunLoadBalanceStreamAccountJob(*lbStreamAccountJob)'));assert(!entry.includes('exec.Command')&&!entry.includes('os.Getenv'));
});
test('fixed child unit has a live parent dependency and no boot/restart activation',()=>{
 for(const line of['BindsTo=panel-lbstream-install@%i.service','After=panel-lbstream-install@%i.service','Type=exec','Slice=system.slice','User=root','Group=root','ExecStart=/opt/panel/bin/panel-executor --load-balance-stream-account-job=%i','Restart=no','RemainAfterExit=no','KillMode=control-group','RuntimeMaxSec=70s','TimeoutStopSec=5s','NoNewPrivileges=yes','ProtectSystem=strict','PrivateNetwork=yes','RestrictAddressFamilies=AF_UNIX','MemoryHigh=256M','MemoryMax=256M','MemorySwapMax=0','TasksMax=32'])assert(unit.split('\n').includes(line),line);
 assert(!unit.includes('[Install]')&&!unit.includes('WantedBy=')&&!unit.includes('CAP_SYS_ADMIN')&&!unit.includes('CAP_SYS_PTRACE')&&!unit.includes('sudo '));
 const effects=unit.split('\n').filter(v=>v.startsWith('Exec'));assert.deepEqual(effects,['ExecStart=/opt/panel/bin/panel-executor --load-balance-stream-account-job=%i']);
 assert.equal(unit.split('\n').filter(v=>v.startsWith('ReadWritePaths=')).join(''),'ReadWritePaths=/etc /var/lib/panel-executor/load-balance-stream-identity');
});
test('production worker retains independent authority and create-once checks',()=>{
 const job=readLegacyContractFile(new URL('../internal/executor/load_balance_stream_account_job_linux.go',import.meta.url),'utf8'),create=readLegacyContractFile(new URL('../internal/executor/load_balance_stream_account_create_linux.go',import.meta.url),'utf8');
 for(const text of['readLoadBalanceStreamAccountPermit(job)','holdLoadBalanceStreamAccountParent(ctx, record.value, j)','parent.permitRecord = record','checkLoadBalanceStreamAccountChildKernel(ctx, parent)','prepareLoadBalanceStreamSystemAccount(ctx, parent)'])assert(job.includes(text),text);
 for(const text of['parent.permitRecord.current()','source.checkInstall(check, grant)','parent.j.officialAuthority(check)','configuration.current()','prepareLoadBalanceStreamAccountAt(active, store, intent, ops)','validateLoadBalanceStreamAccountCreationDelta(before, after)'])assert(create.includes(text),text);
 assert(!job.includes('os.Remove')&&!create.includes('os.Remove')&&!create.includes('/bin/sh'));
});
test('original parent entry and unit cannot be a generic Root command or boot hook',()=>{
 const parent=readLegacyContractFile(new URL('../dev/panel-lbstream-install@.service',import.meta.url),'utf8');
 assert(main.includes('flag.String("load-balance-stream-install-job", ""'));
 const argumentGate='if err := validateExecutorCLIArguments(flag.CommandLine, os.Args[1:]); err != nil {';
 assert(main.indexOf(argumentGate)>main.indexOf('flag.Parse()')&&main.indexOf(argumentGate)<main.indexOf('if lbStreamInstallEntry {'));
 const argumentsSource=readLegacyContractFile(new URL('../cmd/executor/cli_arguments.go',import.meta.url),'utf8');
 for(const required of ['if f.Name == "site-cli" || f.Name == "database-cli" {','if name == "" {','if flags.NArg() != 0 {','executor rejects unexpected positional arguments','value == "" || flags.NFlag() != 1','argv[head] != "--"','!slices.Equal(argv[head+1:], flags.Args())'])assert(argumentsSource.includes(required),required);
 const nativeArgumentsTests=readLegacyContractFile(new URL('../cmd/executor/cli_arguments_linux_test.go',import.meta.url),'utf8');
 assert(nativeArgumentsTests.includes('func TestExecutorCLIEntryRejectsAmbiguityBeforeAnyHostDispatch(')&&nativeArgumentsTests.includes('main()'));
 const begin=main.indexOf('if lbStreamInstallEntry {'),end=main.indexOf('lbStreamAccountEntry := false');assert(begin>0&&end>begin);
 const entry=main.slice(begin,end);assert(entry.includes('len(os.Args) != 2 || os.Args[1] != "--load-balance-stream-install-job="+*lbStreamInstallJob'));assert(entry.includes('executor.RunLoadBalanceStreamInstallJob(*lbStreamInstallJob)'));
 for(const line of['BindsTo=panel.service','After=panel.service','Type=exec','Slice=system.slice','ExecStart=/opt/panel/bin/panel-executor --load-balance-stream-install-job=%i','Restart=no','RemainAfterExit=no','KillMode=control-group','RuntimeMaxSec=180s','TimeoutStopSec=5s','NoNewPrivileges=yes','ProtectSystem=strict','PrivateNetwork=yes','RestrictAddressFamilies=AF_UNIX','ReadWritePaths=/etc/panel/security-apps /var/lib/panel-executor','MemoryMax=256M','MemorySwapMax=0','TasksMax=32'])assert(parent.split('\n').includes(line),line);
 const parentCaps='CapabilityBoundingSet=CAP_CHOWN CAP_DAC_READ_SEARCH CAP_FOWNER CAP_SETUID CAP_SETGID';
 const childCaps=parentCaps.replace('CAP_CHOWN ', 'CAP_CHOWN CAP_DAC_OVERRIDE ');
 assert.equal(parent.split('\n').find(line=>line.startsWith('CapabilityBoundingSet=')),parentCaps);
 assert.equal(unit.split('\n').find(line=>line.startsWith('CapabilityBoundingSet=')),childCaps);
 assert(!parent.includes('[Install]')&&!parent.includes('WantedBy=')&&!parent.includes('CAP_SYS_PTRACE')&&!parent.includes('CAP_SYS_ADMIN')&&!parent.includes(' /etc\n'));
 const controller=readLegacyContractFile(new URL('../internal/executor/load_balance_stream_install_controller_linux.go',import.meta.url),'utf8');
 for(const value of['checkLoadBalanceStreamInstallParentKernel(ctx, job)','appcatalog.VerifyLoadBalanceStreamReleaseEnvelope','createLoadBalanceStreamInstallationJournalAt','bindLoadBalanceStreamInstallationGate','w.accountChild(ctx)','prepareLoadBalanceStreamModulePublicationAt','publication.publish(active, authorize)','writeStreamInstallationReceipt','--wait','InvocationID'])assert(controller.includes(value),value);
 assert(!controller.includes('reset-failed')&&!controller.includes('os.Remove')&&!controller.includes('/bin/sh')&&!controller.includes('daemon-reload')&&!controller.includes('"--no-block", unit'));
});
