//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"local/panel/internal/executor"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

type peerKey struct{}

func main() {
	socket := flag.String("socket", "/run/panel-executor/control.sock", "Unix socket")
	install := flag.String("install-job", "", "run a reviewed runtime installation job")
	sealInstall := flag.String("seal-install-attempt", "", "seal only this stopped native installation attempt")
	prepare := flag.String("prepare-site", "", "create an isolated site account")
	servePHP := flag.String("serve-php", "", "serve one managed PHP pool")
	siteCLI := flag.String("site-cli", "", "run the CLI bound to this site")
	nginxOp := flag.String("nginx-operation", "", "execute a fixed Nginx service operation")
	nginxRollback := flag.String("nginx-rollback", "", "recover an uncommitted Nginx change")
	recoverNginx := flag.Bool("recover-nginx", false, "restore unfinished Nginx selections at boot")
	gatewayOp := flag.String("gateway-operation", "", "execute a fixed independent gateway operation")
	migrateGateway := flag.Bool("migrate-panel-gateway", false, "persistently migrate the panel entry with independent recovery")
	recoverGateway := flag.Bool("recover-panel-gateway", false, "recover an unfinished independent gateway migration")
	checkAccessRecovery := flag.Bool("check-panel-access-recovery", false, "check unresolved access settings and archive restores before an update")
	normalizeAccessRenderer := flag.Bool("normalize-panel-access-renderer", false, "durably update only an exact historic managed access renderer after publication")
	checkAccessRenderer := flag.Bool("check-panel-access-renderer", false, "check an exact historic or current access renderer without writing configuration")
	printGatewayConfig := flag.Bool("print-gateway-config", false, "print the standalone control gateway template without starting or migrating services")
	prepareSSHSocketRuntime := flag.Bool("prepare-ssh-socket-runtime", false, "prepare only the fixed active SSH socket runtime directory")
	sshApply := flag.String("ssh-change-apply", "", "apply one prepared fixed SSH transaction")
	sshCommit := flag.String("ssh-change-commit", "", "commit one SSH transaction with recorded actual new-login proof")
	sshRollback := flag.String("ssh-change-rollback", "", "restore one original SSH transaction")
	sshProve := flag.String("ssh-confirm-login", "", "record actual fresh SSH session proof for one transaction")
	sshRecover := flag.Bool("recover-ssh-changes", false, "recover interrupted, expired or pre-boot SSH changes")
	sshCheck := flag.Bool("check-ssh-changes", false, "read-only admission check for pending SSH changes")
	recoverSecurityApps := flag.Bool("recover-security-apps", false, "recover interrupted fixed security software operations")
	recoverIntrusion := flag.Bool("recover-intrusion-transaction", false, "recover one original intrusion transaction using fixed JSON on stdin")
	intrusionMigrationWorker := flag.String("intrusion-migration-worker", "", "run the fixed helper for one original intrusion migration job")
	observeIntrusionBackend := flag.String("observe-intrusion-backend-recovery", "", "fence one original intrusion backend attempt and reconcile its qualified fixed startup files")
	checkSecurityRecovery := flag.Bool("check-security-apps-recovery", false, "refuse updates while fixed security recovery is pending")
	checkIntrusionStartup := flag.Bool("check-intrusion-startup-history", false, "verify closed intrusion startup history before an update")
	checkIntrusionMigration := flag.Bool("check-intrusion-migration-history", false, "verify original migration helper launches before an update")
	checkIntrusionFactory := flag.Bool("check-intrusion-factory-retirement", false, "verify original factory retirement and current-target closure before an update")
	checkMySQLRehearsals := flag.Bool("check-mysql-rehearsals", false, "read-only check for unfinished isolated MySQL restore rehearsals")
	mysqlCleanupStart := flag.String("start-mysql-rehearsal-cleanup", "", "start one fixed isolated cleanup attempt")
	mysqlCleanupResume := flag.String("resume-mysql-rehearsal-cleanup", "", "explicitly resume an interrupted original cleanup with a distinct worker identity")
	mysqlCleanupInspect := flag.String("inspect-mysql-rehearsal-cleanup", "", "read only original cleanup worker and durable result")
	mysqlCleanupWorker := flag.String("mysql-rehearsal-cleanup-worker", "", "run only inside the bound independent cleanup unit")
	mysqlMaintenanceInspect := flag.String("inspect-mysql-maintenance-cleanup", "", "read only the original dedicated administrator cleanup record")
	mysqlMaintenanceStart := flag.String("start-mysql-maintenance-cleanup", "", "dispatch one bound independent administrator cleanup worker")
	mysqlMaintenanceWorker := flag.String("mysql-maintenance-cleanup-worker", "", "run only in the original bound independent administrator cleanup unit")
	mysqlMaintenanceResume := flag.String("resume-mysql-maintenance-cleanup", "", "explicitly continue the original administrator retirement after managed job, revision and dispatch fences")
	mysqlWholeRecovery := flag.String("recover-mysql-restore", "", "reconcile one original stopped whole-instance restore without replaying its archive")
	mysqlWholeRecoveryInspect := flag.String("inspect-mysql-restore-recovery", "", "read the immutable original whole-instance recovery history")
	mysqlWholeWorkerStart := flag.String("start-mysql-restore-recovery", "", "start or explicitly resume the original recovery worker; fixed request on stdin")
	mysqlWholeWorkerInspect := flag.String("inspect-mysql-restore-recovery-worker", "", "read only the original recovery worker and durable receipt")
	mysqlWholeWorker := flag.String("mysql-restore-recovery-worker", "", "run only in the original bound whole-instance recovery unit")
	initializePanelAccess := flag.Bool("initialize-panel-access", false, "initialize an empty first-install entry from the disabled database configuration")
	firewallRollback := flag.String("firewall-rollback", "", "recover an unconfirmed firewall change")
	recoverFirewall := flag.Bool("recover-firewall", false, "restore unfinished firewall changes at boot")
	restoreSystem := flag.String("restore-system", "", "decrypt and verify a system backup into an empty root")
	inspectSystem := flag.String("inspect-system", "", "verify control metadata backup without writing a destination")
	restoreRoot := flag.String("restore-root", "", "empty destination root for a system restore")
	passphraseFile := flag.String("passphrase-file", "", "0600 file containing the system backup passphrase")
	exportWAFLogs := flag.String("export-waf-native-logs", "", "export encrypted native metadata log and completed archive history bound to a control snapshot")
	inspectWAFLogs := flag.String("inspect-waf-native-logs", "", "authenticate native log history without replacing current target logs")
	stageWAFLogs := flag.String("stage-waf-native-logs", "", "stage authenticated inert native log history without replacing target current logs")
	restoreWAFLogs := flag.String("restore-waf-native-logs", "", "publish authenticated historical log metadata after Core and native policy recovery")
	wafLogStage := flag.String("waf-native-log-stage", "", "exact existing authenticated native log staging directory")
	exportWAFNative := flag.String("export-waf-native", "", "export a complete native WAF engine bound to this authenticated control snapshot")
	inspectWAFNative := flag.String("inspect-waf-native", "", "authenticate a native WAF component without writing or activating an engine")
	stageWAFNative := flag.String("stage-waf-native", "", "stage an authenticated native WAF component as inert private metadata")
	restoreWAFNative := flag.String("restore-waf-native-material", "", "restore authenticated native WAF material into a new private offline workspace")
	restoreWAFEngine := flag.String("restore-waf-native-engine", "", "publish an authenticated native WAF engine with durable recovery; no site activation")
	restoreWAFPolicy := flag.String("restore-waf-native-policy", "", "restore authenticated native WAF website policy after Core and website recovery")
	wafNativeControl := flag.String("waf-native-control", "", "authenticated control snapshot bound to the native WAF component")
	wafNativeEngine := flag.String("waf-native-engine", "", "exact ready native WAF build job to export")
	wafNativeOutput := flag.String("waf-native-output", "", "new private .pwaf output or new private staging directory")
	exportRecoverySet := flag.String("export-recovery-set", "", "export all snapshot-registered website and SQL backups as an encrypted recovery set")
	exportRecoveryHistory := flag.String("export-recovery-history", "", "export every snapshot-registered backup archive as an encrypted history supplement")
	inspectRecoverySet := flag.String("inspect-recovery-set", "", "authenticate and inspect a recovery set without extracting or applying data")
	recoverySetOutput := flag.String("recovery-set-output", "", "new .prset.age file in an existing root-private directory")
	recoverySetNativeEngine := flag.String("recovery-set-native-engine", "", "original authenticated .pwaf component to include with native log history")
	recoverySetNativeLogs := flag.String("recovery-set-native-logs", "", "original authenticated native log history component to include with its engine")
	stageRecoverySet := flag.String("stage-recovery-set", "", "authenticate and stage backup inputs without applying them to the host")
	recoveryStageOutput := flag.String("recovery-stage-output", "", "new staging directory in an existing root-private parent")
	reconstructMySQL := flag.String("reconstruct-mysql", "", "reconstruct the MySQL phase from authenticated staged recovery inputs on a fresh installation with Core stopped")
	recoveryMySQLWork := flag.String("recovery-mysql-work", "", "existing root-private workspace for persistent MySQL reconstruction records")
	reconstructMariaDB := flag.String("reconstruct-mariadb", "", "reconstruct MariaDB from authenticated staged inputs; start new instances for component verification")
	recoveryMariaDBWork := flag.String("recovery-mariadb-work", "", "existing root-private workspace for persistent MariaDB reconstruction records")
	restoreCoreMetadata := flag.String("restore-core-metadata", "", "atomically apply an authenticated Core database/key pair with panel.service stopped")
	rollbackCoreMetadata := flag.String("rollback-core-metadata", "", "roll back the unchanged Core directory transaction from this authenticated backup")
	coreRecoveryWork := flag.String("core-recovery-work", "", "existing root-private workspace on the same filesystem as Core data")
	reconstructWeb := flag.String("reconstruct-websites", "", "restore authenticated website public data and managed runtime bindings on a fresh installation with Core stopped")
	recoveryWebWork := flag.String("recovery-web-work", "", "existing root-private workspace for persistent website recovery records")
	restoreAccess := flag.String("restore-recovery-access", "", "import authenticated gateway access after its Core recovery transaction")
	restoreBackups := flag.String("restore-recovery-backups", "", "restore authenticated recovery-set archive files after Core metadata import with Core stopped")
	inspectRecoveryServices := flag.String("inspect-recovery-services", "", "compare every authenticated source service intent with the target without changing services")
	restoreRecoveryCertificates := flag.String("restore-recovery-certificates", "", "restore authenticated registered certificate material after Core import with Core stopped")
	restoreRecoveryWAF := flag.String("restore-recovery-waf", "", "restore authenticated Nginx WAF revision with durable interruption/compensation records")
	recoveryWAFWork := flag.String("recovery-waf-work", "", "existing root-private workspace for WAF recovery")
	retainRecoveryEvidence := flag.String("retain-recovery-evidence", "", "retain authenticated inert source history outside live configuration and recovery directories")
	mysqlPrepare := flag.String("prepare-mysql", "", "create an isolated database account")
	mysqlServe := flag.String("serve-mysql", "", "serve an isolated database instance")
	mysqlJob := flag.String("database-job", "", "run a managed database operation")
	mysqlCLI := flag.String("database-cli", "", "run a local root database client")
	mysqlOverwriteRecovery := flag.Bool("recover-database-overwrites", false, "recover interrupted database replacement operations")
	mariaDBOverwriteCheck := flag.Bool("check-mariadb-overwrites", false, "check MariaDB replacement decisions before an update")
	mariaDBTLSPrepare := flag.String("prepare-mariadb-tls", "", "prepare persistent instance TLS without restarting service or changing database data")
	terminalServer := flag.String("terminal-server", "", "serve restricted terminal sessions on a private Unix socket")
	terminalUser := flag.String("terminal-user", "panel-task", "fixed identity for terminal-server")
	sftpJob := flag.String("sftp-job", "", "run one root-only SFTP account job")
	dockerJob := flag.String("docker-job", "", "run one Docker image or container job")
	composeJob := flag.String("compose-job", "", "run one managed Docker Compose project job")
	recoverCompose := flag.Bool("recover-compose", false, "clean interrupted Docker Compose operations")
	redisServe := flag.String("serve-redis", "", "serve one managed Redis instance")
	mariadbServe := flag.String("serve-mariadb", "", "serve one managed MariaDB instance")
	mariadbInit := flag.String("init-mariadb", "", "initialize one managed MariaDB data directory")
	nodeServe := flag.String("serve-node", "", "serve one managed Node.js application")
	appDependencies := flag.String("install-app-dependencies", "", "install fixed module dependencies")
	pm2Serve := flag.String("serve-pm2", "", "serve one isolated PM2 application")
	nfsMount := flag.String("mount-nfs", "", "mount a managed NFS share")
	nfsUnmount := flag.String("unmount-nfs", "", "unmount a managed NFS share")
	wafEngineBuild := flag.String("build-waf-engine", "", "build a pinned WAF engine without activating any site")
	wafEngineVerify := flag.String("verify-waf-engine", "", "verify a built WAF engine without activating any site")
	wafRecover := flag.Bool("recover-waf-config", false, "restore an interrupted WAF configuration before Nginx startup")
	recoveryWorker := flag.String("recovery-worker", "", "run an independently owned original collection recovery; private input on stdin")
	serveRecoveryProgress := flag.Bool("serve-recovery-progress", false, "serve only bounded recovery progress while Core is protected")
	revokeRecoverySessions := flag.Bool("revoke-recovery-sessions", false, "revoke source sessions and pause restored mail using an inherited owner-held Core directory and private stdin")
	flag.Parse()
	migrationWorkerRequested := false
	migrationCheckRequested := false
	factoryCheckRequested := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "intrusion-migration-worker" {
			migrationWorkerRequested = true
		}
		if f.Name == "check-intrusion-migration-history" {
			migrationCheckRequested = true
		}
		if f.Name == "check-intrusion-factory-retirement" {
			factoryCheckRequested = true
		}
	})
	if factoryCheckRequested {
		if !*checkIntrusionFactory || flag.NFlag() != 1 || flag.NArg() != 0 || len(os.Args) != 2 {
			log.Fatal("intrusion factory retirement inspection accepts only its true standalone flag")
		}
		if err := executor.CheckIntrusionFactoryRetirement(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if migrationCheckRequested {
		if !*checkIntrusionMigration || flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("intrusion migration inspection accepts only its true standalone flag")
		}
		if err := executor.CheckIntrusionMigrationHistory(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if migrationWorkerRequested {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("intrusion migration worker accepts only one original job identity")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := executor.RunIntrusionMigrationWorker(ctx, *intrusionMigrationWorker, func(message string) { log.Print(message) }); err != nil {
			log.Fatal(err)
		}
		return
	}
	observerRequested := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "observe-intrusion-backend-recovery" {
			observerRequested = true
		}
	})
	if observerRequested {
		if flag.NFlag() != 1 || len(flag.Args()) != 0 {
			log.Fatal("intrusion backend observer accepts only one original identity")
		}
		receipt, err := executor.ObserveIntrusionBackendRecovery(*observeIntrusionBackend)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(receipt); err != nil {
			log.Fatal(err)
		}
		if receipt.State != "not_published" {
			os.Exit(2)
		}
		return
	}
	wholeRecoveryChosen := ""
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "recover-mysql-restore" || f.Name == "inspect-mysql-restore-recovery" || f.Name == "start-mysql-restore-recovery" || f.Name == "inspect-mysql-restore-recovery-worker" || f.Name == "mysql-restore-recovery-worker" {
			wholeRecoveryChosen = f.Name
		}
	})
	if wholeRecoveryChosen != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("whole-instance recovery accepts exactly one original job ID and no other flags")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		if wholeRecoveryChosen == "mysql-restore-recovery-worker" {
			workerCtx, stop := context.WithTimeout(context.Background(), 19*time.Minute)
			defer stop()
			if e := executor.RunMySQLWholeRecoveryWorker(workerCtx, *mysqlWholeWorker); e != nil {
				log.Fatal(e)
			}
			return
		}
		if wholeRecoveryChosen == "start-mysql-restore-recovery" || wholeRecoveryChosen == "inspect-mysql-restore-recovery-worker" {
			requestCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			var result executor.MySQLWholeRecoveryWorkStatus
			var e error
			if wholeRecoveryChosen == "start-mysql-restore-recovery" {
				raw, readErr := io.ReadAll(io.LimitReader(os.Stdin, 4097))
				if readErr != nil || len(raw) > 4096 {
					log.Fatal("recovery request must fit the fixed 4096-byte stdin contract")
				}
				var req executor.MySQLWholeRecoveryRequest
				decoder := json.NewDecoder(bytes.NewReader(raw))
				decoder.DisallowUnknownFields()
				if e = decoder.Decode(&req); e != nil {
					log.Fatal("invalid original recovery request")
				}
				if e = decoder.Decode(new(any)); e != io.EOF {
					log.Fatal("recovery request contains additional values")
				}
				result, e = executor.StartMySQLWholeRecoveryWorker(requestCtx, *mysqlWholeWorkerStart, req)
			} else {
				result, e = executor.InspectMySQLWholeRecoveryWorker(requestCtx, *mysqlWholeWorkerInspect)
			}
			if e != nil {
				log.Fatal(e)
			}
			if e = json.NewEncoder(os.Stdout).Encode(result); e != nil {
				log.Fatal(e)
			}
			return
		}
		var result executor.MySQLWholeRestoreRecoveryStatus
		var e error
		if wholeRecoveryChosen == "recover-mysql-restore" {
			result, e = executor.RecoverMySQLWholeRestore(ctx, *mysqlWholeRecovery)
		} else {
			result, e = executor.InspectMySQLWholeRestoreRecovery(ctx, *mysqlWholeRecoveryInspect)
		}
		if e != nil {
			log.Fatal(e)
		}
		if e = json.NewEncoder(os.Stdout).Encode(result); e != nil {
			log.Fatal(e)
		}
		return
	}
	maintenanceChosen := ""
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "inspect-mysql-maintenance-cleanup" || f.Name == "resume-mysql-maintenance-cleanup" || f.Name == "start-mysql-maintenance-cleanup" || f.Name == "mysql-maintenance-cleanup-worker" {
			maintenanceChosen = f.Name
		}
	})
	if maintenanceChosen != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("maintenance cleanup accepts exactly one original job identity, no paths or additional flags")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		if maintenanceChosen == "mysql-maintenance-cleanup-worker" {
			workerCtx, stop := context.WithTimeout(context.Background(), 9*time.Minute)
			defer stop()
			if e := executor.RunMySQLMaintenanceCleanupWorker(workerCtx, *mysqlMaintenanceWorker); e != nil {
				log.Fatal(e)
			}
			return
		}
		var result executor.MySQLMaintenanceCleanupStatus
		var e error
		if maintenanceChosen == "inspect-mysql-maintenance-cleanup" {
			result, e = executor.InspectMySQLMaintenanceCleanup(ctx, *mysqlMaintenanceInspect)
		} else if maintenanceChosen == "start-mysql-maintenance-cleanup" {
			result, e = executor.StartMySQLMaintenanceCleanup(ctx, *mysqlMaintenanceStart, false)
		} else {
			result, e = executor.ResumeMySQLMaintenanceCleanup(ctx, *mysqlMaintenanceResume)
		}
		if e != nil {
			log.Fatal(e)
		}
		if e = json.NewEncoder(os.Stdout).Encode(result); e != nil {
			log.Fatal(e)
		}
		return
	}
	cleanupChosen := ""
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "start-mysql-rehearsal-cleanup", "resume-mysql-rehearsal-cleanup", "inspect-mysql-rehearsal-cleanup", "mysql-rehearsal-cleanup-worker":
			cleanupChosen = f.Name
		}
	})
	if cleanupChosen != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("cleanup helper accepts one fixed identity operation, no paths or additional flags")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if cleanupChosen == "mysql-rehearsal-cleanup-worker" {
			workerCtx, workerCancel := context.WithTimeout(context.Background(), 9*time.Minute)
			defer workerCancel()
			if e := executor.RunMySQLRehearsalCleanupWorker(workerCtx, *mysqlCleanupWorker); e != nil {
				log.Fatal(e)
			}
			return
		}
		var result executor.MySQLCleanupStatus
		var e error
		switch cleanupChosen {
		case "start-mysql-rehearsal-cleanup":
			result, e = executor.StartMySQLRehearsalCleanup(ctx, *mysqlCleanupStart, false)
		case "resume-mysql-rehearsal-cleanup":
			result, e = executor.StartMySQLRehearsalCleanup(ctx, *mysqlCleanupResume, true)
		case "inspect-mysql-rehearsal-cleanup":
			result, e = executor.InspectMySQLRehearsalCleanup(ctx, *mysqlCleanupInspect)
		}
		if e != nil {
			log.Fatal(e)
		}
		if e = json.NewEncoder(os.Stdout).Encode(result); e != nil {
			log.Fatal(e)
		}
		return
	}
	rehearsalCheckVisited := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "check-mysql-rehearsals" {
			rehearsalCheckVisited = true
		}
	})
	if rehearsalCheckVisited {
		if !*checkMySQLRehearsals || flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("MySQL rehearsal check accepts exactly its fixed flag, no paths or arguments")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := executor.CheckMySQLRehearsals(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *sealInstall != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("native seal accepts only the original fixed job identity")
		}
		if err := executor.SealInstallAttempt(*sealInstall); err != nil {
			log.Fatal(err)
		}
		return
	}
	sshFlags := map[string]string{"ssh-change-apply": "apply", "ssh-change-commit": "commit", "ssh-change-rollback": "rollback", "ssh-confirm-login": "prove", "recover-ssh-changes": "recover", "check-ssh-changes": "check"}
	sshChosen := ""
	flag.Visit(func(f *flag.Flag) {
		if _, ok := sshFlags[f.Name]; ok {
			sshChosen = f.Name
		}
	})
	if sshChosen != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("SSH helper accepts exactly one fixed operation, no paths or additional flags")
		}
		if sshChosen == "recover-ssh-changes" && !*sshRecover || sshChosen == "check-ssh-changes" && !*sshCheck {
			log.Fatal("SSH helper operation cannot be false")
		}
		ids := map[string]string{"ssh-change-apply": *sshApply, "ssh-change-commit": *sshCommit, "ssh-change-rollback": *sshRollback, "ssh-confirm-login": *sshProve}
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		result, err := executor.RunSSHChangeHelper(ctx, sshFlags[sshChosen], ids[sshChosen])
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *revokeRecoverySessions {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("session helper accepts only its fixed flag and private inherited inputs")
		}
		directory := os.NewFile(3, "inherited-recovery-core")
		defer directory.Close()
		if err := executor.RunRecoverySessionRevoker(context.Background(), directory, os.Stdin); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *recoveryWorker != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("recovery worker accepts only its original import identity and private stdin")
		}
		in, e := executor.ReadRecoveryWorkerInput(os.Stdin)
		if e != nil {
			log.Fatal("invalid private recovery input")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		defer cancel()
		if e = executor.RunRecoveryWorker(ctx, *recoveryWorker, in); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *serveRecoveryProgress {
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			log.Fatal("read-only recovery progress accepts no arguments")
		}
		if e := executor.ServeRecoveryProgress(context.Background()); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *exportWAFLogs != "" || *inspectWAFLogs != "" || *stageWAFLogs != "" || *restoreWAFLogs != "" || *wafLogStage != "" {
		chosen := 0
		for _, op := range []string{*exportWAFLogs, *inspectWAFLogs, *stageWAFLogs, *restoreWAFLogs} {
			if op != "" {
				chosen++
			}
		}
		if chosen != 1 || *passphraseFile == "" || len(flag.Args()) != 0 {
			log.Fatal("choose one native log history operation with its private passphrase file")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if *restoreWAFLogs != "" {
			if flag.NFlag() != 6 || *wafNativeControl == "" || *wafNativeOutput == "" || *wafLogStage == "" || *coreRecoveryWork == "" {
				log.Fatal("native log recovery requires only history, control, passphrase, applied Core workspace, original stage and existing recovery workspace")
			}
			report, err := executor.RestoreWAFNativeLogHistory(ctx, *restoreWAFLogs, *wafNativeControl, *passphraseFile, *wafLogStage, *coreRecoveryWork, *wafNativeOutput)
			if err != nil {
				log.Fatal(err)
			}
			if err = json.NewEncoder(os.Stdout).Encode(report); err != nil {
				log.Fatal(err)
			}
			return
		}
		if *stageWAFLogs != "" {
			if flag.NFlag() != 4 || *wafNativeControl == "" || *wafNativeOutput == "" {
				log.Fatal("native log staging accepts only history, control, private output and passphrase file")
			}
			report, err := executor.StageWAFNativeLogHistory(ctx, *stageWAFLogs, *wafNativeControl, *passphraseFile, *wafNativeOutput)
			if err != nil {
				log.Fatal(err)
			}
			if err = json.NewEncoder(os.Stdout).Encode(report); err != nil {
				log.Fatal(err)
			}
			return
		}
		var report executor.WAFNativeLogReport
		var err error
		if *exportWAFLogs != "" {
			if flag.NFlag() != 3 || *wafNativeOutput == "" {
				log.Fatal("native log export accepts only control, private output and passphrase file")
			}
			report, err = executor.ExportWAFNativeLogHistory(ctx, *exportWAFLogs, *passphraseFile, *wafNativeOutput)
		} else {
			if flag.NFlag() != 3 || *wafNativeControl == "" {
				log.Fatal("native log inspection accepts only history, control and passphrase file")
			}
			report, err = executor.InspectWAFNativeLogHistory(ctx, *inspectWAFLogs, *wafNativeControl, *passphraseFile)
		}
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(report); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *exportWAFNative != "" || *inspectWAFNative != "" || *stageWAFNative != "" || *restoreWAFNative != "" || *restoreWAFEngine != "" || *restoreWAFPolicy != "" || *wafNativeControl != "" || *wafNativeEngine != "" || *wafNativeOutput != "" {
		operations := 0
		for _, value := range []string{*exportWAFNative, *inspectWAFNative, *stageWAFNative, *restoreWAFNative, *restoreWAFEngine, *restoreWAFPolicy} {
			if value != "" {
				operations++
			}
		}
		if operations != 1 || *passphraseFile == "" || len(flag.Args()) != 0 {
			log.Fatal("native WAF backup requires exactly one operation and a private passphrase file")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if *restoreWAFPolicy != "" {
			if flag.NFlag() != 5 || *wafNativeControl == "" || *wafNativeOutput == "" || *coreRecoveryWork == "" || *wafNativeEngine != "" {
				log.Fatal("native WAF policy recovery accepts component, control, private workspace, passphrase and applied Core workspace only")
			}
			report, err := executor.RestoreWAFNativePolicy(ctx, *restoreWAFPolicy, *wafNativeControl, *passphraseFile, *coreRecoveryWork, *wafNativeOutput)
			if err != nil {
				log.Fatal(err)
			}
			if err = json.NewEncoder(os.Stdout).Encode(report); err != nil {
				log.Fatal(err)
			}
			return
		}
		var report executor.WAFNativeBackupReport
		var err error
		switch {
		case *exportWAFNative != "":
			if flag.NFlag() != 4 || *wafNativeEngine == "" || *wafNativeOutput == "" || *wafNativeControl != "" {
				log.Fatal("native WAF export accepts only control snapshot, engine ID, output and passphrase file")
			}
			report, err = executor.ExportWAFNativeBackup(ctx, *exportWAFNative, *passphraseFile, *wafNativeEngine, *wafNativeOutput)
		case *inspectWAFNative != "":
			if flag.NFlag() != 3 || *wafNativeControl == "" || *wafNativeEngine != "" || *wafNativeOutput != "" {
				log.Fatal("native WAF inspection accepts only component, control snapshot and passphrase file")
			}
			report, err = executor.InspectWAFNativeBackup(ctx, *inspectWAFNative, *wafNativeControl, *passphraseFile)
		case *stageWAFNative != "":
			if flag.NFlag() != 4 || *wafNativeControl == "" || *wafNativeOutput == "" || *wafNativeEngine != "" {
				log.Fatal("native WAF staging accepts only component, control snapshot, output and passphrase file")
			}
			report, err = executor.StageWAFNativeBackup(ctx, *stageWAFNative, *wafNativeControl, *passphraseFile, *wafNativeOutput)
		case *restoreWAFNative != "":
			if flag.NFlag() != 4 || *wafNativeControl == "" || *wafNativeOutput == "" || *wafNativeEngine != "" {
				log.Fatal("native WAF material recovery accepts only component, control snapshot, output and passphrase file")
			}
			report, err = executor.RestoreWAFNativeMaterial(ctx, *restoreWAFNative, *wafNativeControl, *passphraseFile, *wafNativeOutput)
		case *restoreWAFEngine != "":
			if flag.NFlag() != 4 || *wafNativeControl == "" || *wafNativeOutput == "" || *wafNativeEngine != "" {
				log.Fatal("native WAF engine recovery accepts only component, control snapshot, existing private workspace and passphrase file")
			}
			report, err = executor.RestoreWAFNativeEngine(ctx, *restoreWAFEngine, *wafNativeControl, *passphraseFile, *wafNativeOutput)
		}
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(report); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *wafEngineBuild != "" || *wafEngineVerify != "" || *wafRecover {
		if flag.NFlag() != 1 || len(flag.Args()) != 0 {
			log.Fatal("WAF offline operations accept exactly one operation flag")
		}
		var err error
		switch {
		case *wafEngineBuild != "":
			err = executor.RunWAFEngineBuild(*wafEngineBuild)
		case *wafEngineVerify != "":
			err = executor.VerifyWAFEngineBuild(*wafEngineVerify)
		default:
			err = executor.RecoverWAFConfiguration()
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if *retainRecoveryEvidence != "" {
		if *passphraseFile == "" || *coreRecoveryWork == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("history evidence requires only retain-recovery-evidence, passphrase-file and core-recovery-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		r, err := executor.RetainRecoveryEvidence(ctx, *retainRecoveryEvidence, *passphraseFile, *coreRecoveryWork)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *restoreRecoveryWAF != "" || *recoveryWAFWork != "" {
		if *restoreRecoveryWAF == "" || *recoveryWAFWork == "" || *passphraseFile == "" || *coreRecoveryWork == "" || flag.NFlag() != 4 || len(flag.Args()) != 0 {
			log.Fatal("WAF recovery requires only restore-recovery-waf, passphrase-file, core-recovery-work and recovery-waf-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		r, err := executor.RestoreRecoveryWAF(ctx, *restoreRecoveryWAF, *passphraseFile, *coreRecoveryWork, *recoveryWAFWork)
		if r.SnapshotSHA256 != "" {
			if e := json.NewEncoder(os.Stdout).Encode(r); e != nil {
				log.Fatal(e)
			}
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if *restoreRecoveryCertificates != "" {
		if *passphraseFile == "" || *coreRecoveryWork == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("certificate recovery requires only restore-recovery-certificates, passphrase-file and core-recovery-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		r, err := executor.RestoreRecoveryCertificates(ctx, *restoreRecoveryCertificates, *passphraseFile, *coreRecoveryWork)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *inspectRecoveryServices != "" {
		if *passphraseFile == "" || *coreRecoveryWork == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("service inspection requires only inspect-recovery-services, passphrase-file and core-recovery-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		r, err := executor.InspectRecoveryServices(ctx, *inspectRecoveryServices, *passphraseFile, *coreRecoveryWork)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *restoreBackups != "" {
		if *passphraseFile == "" || *coreRecoveryWork == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("recovery backups requires only restore-recovery-backups, passphrase-file and core-recovery-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		r, err := executor.RestoreRecoveryBackups(ctx, *restoreBackups, *passphraseFile, *coreRecoveryWork)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *restoreAccess != "" {
		if *passphraseFile == "" || *coreRecoveryWork == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("recovery access requires only restore-recovery-access, passphrase-file and core-recovery-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		r, err := executor.RestoreRecoveryAccess(ctx, *restoreAccess, *passphraseFile, *coreRecoveryWork)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *reconstructWeb != "" || *recoveryWebWork != "" {
		if *reconstructWeb == "" || *recoveryWebWork == "" || *passphraseFile == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("website reconstruction requires only reconstruct-websites, passphrase-file and recovery-web-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		defer cancel()
		r, err := executor.RestoreRecoveryWeb(ctx, *reconstructWeb, *passphraseFile, *recoveryWebWork)
		if r.SetID != "" {
			if e := json.NewEncoder(os.Stdout).Encode(r); e != nil {
				log.Fatal(e)
			}
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if *restoreCoreMetadata != "" || *rollbackCoreMetadata != "" || *coreRecoveryWork != "" {
		if (*restoreCoreMetadata == "") == (*rollbackCoreMetadata == "") || *coreRecoveryWork == "" || *passphraseFile == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("choose restore-core-metadata or rollback-core-metadata with only passphrase-file and core-recovery-work")
		}
		bundle := *restoreCoreMetadata
		if *rollbackCoreMetadata != "" {
			bundle = *rollbackCoreMetadata
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		r, err := executor.RestoreRecoveryCoreMetadata(ctx, bundle, *passphraseFile, *coreRecoveryWork, *rollbackCoreMetadata != "")
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *mariaDBTLSPrepare != "" {
		if flag.NFlag() != 1 || len(flag.Args()) != 0 {
			log.Fatal("MariaDB TLS preparation requires only prepare-mariadb-tls")
		}
		managed, err := executor.PrepareMariaDBTLS(*mariaDBTLSPrepare)
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"instance_id": *mariaDBTLSPrepare, "managed_identity": managed, "service_restarted": false}); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *reconstructMariaDB != "" || *recoveryMariaDBWork != "" {
		if *reconstructMariaDB == "" || *recoveryMariaDBWork == "" || *passphraseFile == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("MariaDB reconstruction requires only reconstruct-mariadb, passphrase-file and recovery-mariadb-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		defer cancel()
		r, err := executor.RestoreRecoveryMariaDB(ctx, *reconstructMariaDB, *passphraseFile, *recoveryMariaDBWork)
		if r.SetID != "" {
			if e := json.NewEncoder(os.Stdout).Encode(r); e != nil {
				log.Fatal(e)
			}
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if *reconstructMySQL != "" || *recoveryMySQLWork != "" {
		if *reconstructMySQL == "" || *recoveryMySQLWork == "" || *passphraseFile == "" || flag.NFlag() != 3 || len(flag.Args()) != 0 {
			log.Fatal("MySQL reconstruction requires only reconstruct-mysql, passphrase-file and recovery-mysql-work")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		defer cancel()
		r, err := executor.RestoreRecoveryMySQL(ctx, *reconstructMySQL, *passphraseFile, *recoveryMySQLWork)
		if r.SetID != "" {
			if e := json.NewEncoder(os.Stdout).Encode(r); e != nil {
				log.Fatal(e)
			}
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if *exportRecoverySet != "" || *exportRecoveryHistory != "" || *inspectRecoverySet != "" || *recoverySetOutput != "" || *stageRecoverySet != "" || *recoveryStageOutput != "" || *recoverySetNativeEngine != "" || *recoverySetNativeLogs != "" {
		modes := 0
		for _, value := range []string{*exportRecoverySet, *exportRecoveryHistory, *inspectRecoverySet, *stageRecoverySet} {
			if value != "" {
				modes++
			}
		}
		expectedFlags := 3
		validOutput := false
		switch {
		case *exportRecoverySet != "" || *exportRecoveryHistory != "":
			validOutput = *recoverySetOutput != "" && *recoveryStageOutput == ""
		case *inspectRecoverySet != "":
			expectedFlags = 2
			validOutput = *recoverySetOutput == "" && *recoveryStageOutput == ""
		case *stageRecoverySet != "":
			validOutput = *recoveryStageOutput != "" && *recoverySetOutput == ""
		}
		if *recoverySetNativeEngine != "" || *recoverySetNativeLogs != "" {
			validOutput = validOutput && *exportRecoverySet != "" && *recoverySetNativeEngine != "" && *recoverySetNativeLogs != ""
			expectedFlags += 2
		}
		if modes != 1 || !validOutput || *passphraseFile == "" || len(flag.Args()) != 0 || flag.NFlag() != expectedFlags {
			log.Fatal("choose only one recovery set operation with passphrase-file and its required output")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		var report any
		var err error
		published := false
		if *stageRecoverySet != "" {
			var r executor.RecoverySetStageReport
			r, err = executor.StageRecoverySet(ctx, *stageRecoverySet, *passphraseFile, *recoveryStageOutput)
			report, published = r, r.StagingPublished
		} else {
			var r executor.RecoverySetReport
			if *exportRecoveryHistory != "" {
				r, err = executor.ExportRecoveryHistory(ctx, *exportRecoveryHistory, *passphraseFile, *recoverySetOutput)
			} else if *exportRecoverySet != "" {
				r, err = executor.ExportRecoverySetWithNative(ctx, *exportRecoverySet, *passphraseFile, *recoverySetOutput, executor.RecoveryNativeInputs{Engine: *recoverySetNativeEngine, Logs: *recoverySetNativeLogs})
			} else {
				r, err = executor.InspectRecoverySet(ctx, *inspectRecoverySet, *passphraseFile)
			}
			report, published = r, r.Published
		}
		if err == nil || published {
			if e := json.NewEncoder(os.Stdout).Encode(report); e != nil {
				log.Fatal(e)
			}
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	if *inspectSystem != "" || *restoreSystem != "" || *restoreRoot != "" || *passphraseFile != "" {
		if (*inspectSystem == "" && *restoreSystem == "") || len(flag.Args()) != 0 || *passphraseFile == "" || *inspectSystem != "" && (*restoreSystem != "" || *restoreRoot != "" || flag.NFlag() != 2) || *restoreSystem != "" && (*restoreRoot == "" || flag.NFlag() != 3) {
			log.Fatal("inspection requires only inspect-system and passphrase-file; restore requires only restore-system, restore-root and passphrase-file")
		}
		if *inspectSystem != "" {
			report, e := executor.InspectSystemBackup(*inspectSystem, *passphraseFile)
			if e != nil {
				log.Fatal(e)
			}
			if e = json.NewEncoder(os.Stdout).Encode(report); e != nil {
				log.Fatal(e)
			}
			return
		}
		if e := executor.RestoreSystemBackup(*restoreSystem, *passphraseFile, *restoreRoot); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *recoverIntrusion {
		if flag.NFlag() != 1 || len(flag.Args()) != 0 {
			log.Fatal("intrusion recovery accepts no additional flags or arguments")
		}
		if err := executor.RecoverIntrusionTransaction(os.Stdin, func(step string) { log.Print(step) }); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *recoverSecurityApps || *checkSecurityRecovery || *checkIntrusionStartup {
		if flag.NFlag() != 1 || len(flag.Args()) != 0 {
			log.Fatal("security recovery helper accepts no additional flags or arguments")
		}
		operation := executor.RecoverSecurityApps
		if *checkSecurityRecovery {
			operation = executor.CheckSecurityAppsRecovery
		}
		if *checkIntrusionStartup {
			operation = executor.CheckIntrusionStartupHistory
		}
		if err := operation(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *prepareSSHSocketRuntime {
		if flag.NFlag() != 1 || len(flag.Args()) != 0 {
			log.Fatal("SSH runtime helper accepts no additional flags or arguments")
		}
		if e := executor.PrepareSSHSocketRuntime(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *printGatewayConfig {
		fmt.Print(executor.PanelGatewayMainConfiguration())
		return
	}
	if *mariadbInit != "" {
		if e := executor.InitMariaDB(*mariadbInit); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *terminalServer != "" {
		if e := executor.ServeTerminalSocket(*terminalServer, *terminalUser); e != nil {
			log.Fatal(e)
		}
		return
	}
	if os.Geteuid() != 0 {
		log.Fatal("executor must run under its root systemd unit")
	}
	if *gatewayOp != "" {
		if e := executor.GatewayCommand(*gatewayOp); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *initializePanelAccess {
		if e := executor.InitializePanelAccess(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *migrateGateway {
		if e := executor.MigratePanelGateway(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *recoverGateway {
		if e := executor.RecoverPanelGateway(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *checkAccessRecovery {
		if e := executor.CheckPanelAccessRecovery(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *normalizeAccessRenderer {
		if e := executor.NormalizePanelAccessRenderer(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *checkAccessRenderer {
		if e := executor.CheckPanelAccessRenderer(); e != nil {
			log.Print(e)
			if errors.Is(e, context.DeadlineExceeded) {
				os.Exit(75)
			}
			os.Exit(1)
		}
		return
	}
	for _, operation := range []struct {
		id  string
		run func(string) error
	}{{*appDependencies, executor.InstallAppDependencies}, {*pm2Serve, executor.ServePM2}, {*nfsMount, func(id string) error { return executor.NFSMountOperation(id, false) }}, {*nfsUnmount, func(id string) error { return executor.NFSMountOperation(id, true) }}} {
		if operation.id != "" {
			if e := operation.run(operation.id); e != nil {
				log.Fatal(e)
			}
			return
		}
	}
	if *sftpJob != "" {
		if e := executor.RunSFTPJob(*sftpJob); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *dockerJob != "" {
		if e := executor.RunDockerJob(*dockerJob); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *composeJob != "" {
		if e := executor.RunComposeJob(*composeJob); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *recoverCompose {
		if e := executor.RecoverComposeJobs(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *redisServe != "" {
		if e := executor.ServeRedis(*redisServe); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *mariadbServe != "" {
		if e := executor.ServeMariaDB(*mariadbServe); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *nodeServe != "" {
		if e := executor.ServeNode(*nodeServe); e != nil {
			log.Fatal(e)
		}
		return
	}
	for _, op := range []struct {
		id  string
		run func(string) error
	}{{*mysqlPrepare, executor.PrepareMySQLUser}, {*mysqlServe, executor.ServeMySQL}, {*mysqlJob, executor.RunDatabaseJob}} {
		if op.id != "" {
			if e := op.run(op.id); e != nil {
				log.Fatal(e)
			}
			return
		}
	}
	if *mysqlCLI != "" {
		if e := executor.DatabaseCLI(*mysqlCLI, flag.Args()); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *mysqlOverwriteRecovery {
		if e := errors.Join(executor.RecoverDatabaseOverwrites(), executor.RecoverMariaDBOverwrites()); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *mariaDBOverwriteCheck {
		if e := executor.CheckMariaDBOverwrites(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *nginxOp != "" {
		if e := executor.NginxCommand(*nginxOp); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *nginxRollback != "" {
		if e := executor.NginxRollback(*nginxRollback); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *recoverNginx {
		if e := executor.RecoverNginx(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *firewallRollback != "" {
		if e := executor.FirewallRollback(*firewallRollback); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *recoverFirewall {
		if e := executor.RecoverFirewall(); e != nil {
			log.Fatal(e)
		}
		return
	}
	if *prepare != "" {
		if err := executor.PrepareSiteUser(*prepare); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *servePHP != "" {
		if err := executor.ServePHP(*servePHP); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *siteCLI != "" {
		if err := executor.SiteCLI(*siteCLI, flag.Args()); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *install != "" {
		if err := executor.InstallJob(*install); err != nil {
			log.Fatal(err)
		}
		return
	}
	account, err := user.Lookup("panel")
	if err != nil {
		log.Fatal(err)
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)
	if err = os.MkdirAll(filepath.Dir(*socket), 0750); err != nil {
		log.Fatal(err)
	}
	if err = os.Chown(filepath.Dir(*socket), 0, gid); err != nil {
		log.Fatal(err)
	}
	if st, err := os.Lstat(*socket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			log.Fatal("refusing to replace a non-socket")
		}
		if err = os.Remove(*socket); err != nil {
			log.Fatal(err)
		}
	}
	l, err := net.Listen("unix", *socket)
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	if err = os.Chown(*socket, 0, gid); err != nil {
		log.Fatal(err)
	}
	if err = os.Chmod(*socket, 0660); err != nil {
		log.Fatal(err)
	}
	svc := executor.New(executor.Config{SitesDir: "/srv/panel/sites", ConfDir: "/etc/panel/sites-enabled", StateDir: "/var/lib/panel-executor", NginxBin: "/usr/sbin/nginx", TerminalSocket: "/run/panel-terminal/control.sock", RootTerminalSocket: "/run/panel-terminal-root/control.sock"})
	handler := svc.Handler()
	if err = svc.StartSiteApplyOperations(); err != nil {
		log.Fatal(err)
	}
	if err = svc.StartPHPWorkerOperations(); err != nil {
		log.Fatal(err)
	}
	svc.StartAppModuleWorker()
	svc.StartWAFLifecycleWorkers(context.Background())
	svc.StartPHPOnDemandWakeWorker(context.Background())
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			peer := -1
			if un, ok := c.(*net.UnixConn); ok {
				if raw, er := un.SyscallConn(); er == nil {
					_ = raw.Control(func(fd uintptr) {
						if cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); e == nil {
							peer = int(cred.Uid)
						}
					})
				}
			}
			return context.WithValue(ctx, peerKey{}, peer)
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer, _ := r.Context().Value(peerKey{}).(int)
			if peer != uid && peer != 0 {
				http.Error(w, "forbidden peer", 403)
				return
			}
			handler.ServeHTTP(w, r)
		})}
	log.Print("executor ready on private Unix socket")
	if err = server.Serve(l); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
