// Source-only exact reverse patches keep every historical whole-file pin.
// Unknown edits outside a hunk survive for the original digest check; missing,
// duplicate or changed hunk bytes fail. Production/build inputs are untouched.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {beforeLocalStoreApp} from './local-store-baseline.mjs';
import {beforePHPNovemberRelease} from './php-november-baseline.mjs';
const bytes=readFileSync(new URL('./integration-baseline-hunks.json',import.meta.url));
assert.equal(createHash('sha256').update(bytes).digest('hex'),"df404bad74cf996c2e62e9c67bbe1ec0f04e375d977c813cf17659b77d40d0bb");
const data=JSON.parse(bytes);assert.equal(data.format,1);
export const composeReadinessBaseline=JSON.parse(readFileSync(new URL('./compose-readiness-baseline.json',import.meta.url),'utf8'));
export const composeNoticeBaseline=JSON.parse(readFileSync(new URL('./store-compose-notice-baseline.json',import.meta.url),'utf8'));
function beforeExactStoreChange(file,text,proof) {
 if(file!==proof.file || !proof.changes.some(({current})=>text.includes(current)))return text;
 for(const {current,previous} of proof.changes){
  assert.equal(text.split(current).length,2,'missing, changed or duplicated store fragment: '+file);
  text=text.replace(current,()=>previous);
 }
 return text;
}
export function beforeStoreComposeReadiness(file,text) {
 return beforeExactStoreChange(file,text,composeReadinessBaseline);
}
export function beforeStoreComposeNotice(file,text) {
 return beforeExactStoreChange(file,text,composeNoticeBaseline);
}
export const nginxIngressBaseline=JSON.parse(readFileSync(new URL('./store-nginx-ingress-baseline.json',import.meta.url),'utf8'));
export function beforeStoreNginxIngress(file,text) {
 return beforeExactStoreChange(file,text,nginxIngressBaseline);
}
export const modulePrerequisiteBaseline=JSON.parse(readFileSync(new URL('./store-module-prerequisite-baseline.json',import.meta.url),'utf8'));
export const dockerHostReviewBaseline=JSON.parse(readFileSync(new URL('./store-docker-host-review-baseline.json',import.meta.url),'utf8'));
export function beforeStoreDockerHostReview(file,text) {
 return beforeExactStoreChange(file,text,dockerHostReviewBaseline);
}
export const composeStoppedBaseline=JSON.parse(readFileSync(new URL('./store-compose-stopped-baseline.json',import.meta.url),'utf8'));
export const wafWorkspaceBaseline=JSON.parse(readFileSync(new URL('./waf-workspace-baseline.json',import.meta.url),'utf8'));
export function beforeWafWorkspace(file,text) {
 return beforeExactStoreChange(file,text,wafWorkspaceBaseline);
}
export function beforeStoreComposeStopped(file,text) {
 return beforeExactStoreChange(file,text,composeStoppedBaseline);
}
export function beforeStoreModulePrerequisite(file,text) {
 return beforeExactStoreChange(file,beforeStoreDockerHostReview(file,beforeStoreComposeStopped(file,text)),modulePrerequisiteBaseline);
}
export const registryHealthBadgeBaseline = Object.freeze({
 file: 'web/src/App.vue',
 changes: [
  {current: 'interface RegistryStatus { health_pending?: boolean; compose_ready?: boolean;',
   previous: 'interface RegistryStatus { compose_ready?: boolean;'},
  {current: "    if (status.health_pending) return '已安装 · 运行待核对';\n", previous: ''},
 ],
});
export function beforeRegistryHealthBadge(file, text) {
 return beforeExactStoreChange(file, text, registryHealthBadgeBaseline);
}
export const storeNginxManageBaseline = {
  "file": "web/src/App.vue",
  "current_sha256": "ee6cdf68983d87d70ff14c8a3f285eb287e31299e1126e1372df242941fc3a6e",
  "previous_sha256": "e6b0fe674806c0bf7a1a8f614d8205ab315c25ce4003565f762ba6bcb54285a3",
  "changes": [
    {
      "current": "const canOpenDiskResultDirectory = computed(() => canOpenView(accessPlan.value, \"files\") && accessPlan.value?.role === \"admin\");\nwatch([fileManager, view, pendingDiskDirectory, canOpenDiskResultDirectory] as const, ([manager, currentView, request, permitted]) => {\n  if (!request) return;\n  if (!permitted || currentView !== \"files\" || request.epoch !== accessEpoch) {\n    pendingDiskDirectory.value = undefined;\n    return;\n  }\n  if (manager) {\n    pendingDiskDirectory.value = undefined;\n    manager.navigateSystem(request.path);\n  }\n}, { flush: \"post\" });\nfunction openDiskResultDirectory(path: string) {\n  if (!canOpenDiskResultDirectory.value) return;\n  fileSiteID.value = \"\";\n  pendingDiskDirectory.value = { path, epoch: accessEpoch };\n  go(\"files\");\n}\nfunction siteCommand(site: Site, command: string) {\n",
      "previous": "function siteCommand(site: Site, command: string) {\n"
    },
    {
      "current": "restart_instance: \"重启 MySQL 实例\",\nchange_instance_port: \"修改 MySQL 端口\",\ncreate_database: \"创建数据库\",\n",
      "previous": "restart_instance: \"重启 MySQL 实例\",\ncreate_database: \"创建数据库\",\n"
    },
    {
      "current": "        <SecurityAppManager v-if=\"securityWorkspaceScope\" :key=\"securityWorkspaceEpoch\" ref=\"softwareManager\" :api=\"securityWorkspaceScope.api\" :actor=\"securityWorkspaceScope.actor\" :on-job=\"securityWorkspaceScope.job\" :on-install=\"securityWorkspaceScope.install\" :can-read-host-audit=\"accessPlan?.host_admin === true\" @waf-site-settings=\"openSiteSettings($event, 'waf')\" />\n",
      "previous": "        <SecurityAppManager v-if=\"securityWorkspaceScope\" :key=\"securityWorkspaceEpoch\" ref=\"softwareManager\" :api=\"securityWorkspaceScope.api\" :actor=\"securityWorkspaceScope.actor\" :on-job=\"securityWorkspaceScope.job\" :on-install=\"securityWorkspaceScope.install\" @waf-site-settings=\"openSiteSettings($event, 'waf')\" />\n"
    },
    {
      "current": "function openStatisticsSiteLogs(id: string) {\n  if (!canReadPath(accessPlan.value, `/sites/${id}/logs`) || !sites.value.some(site => site.id === id)) return;\n  openSiteSettings(id, \"logs\");\n}\n",
      "previous": ""
    },
    {
      "current": "        <component :is=\"appModuleComponent\" v-if=\"appModuleComponent\" ref=\"appModuleManager\" :api=\"appModuleAPI\" :on-job=\"appModuleJob\" :on-install=\"appModuleInstall\" :registry=\"appRegistry\" :access=\"accessPlan\" @php-site-settings=\"openSiteSettings($event, 'php')\" @site-logs=\"openStatisticsSiteLogs\" @disk-files=\"openDiskResultDirectory\" @outbound-settings=\"openOutboundSettings\" />\n",
      "previous": "        <component :is=\"appModuleComponent\" v-if=\"appModuleComponent\" ref=\"appModuleManager\" :api=\"appModuleAPI\" :on-job=\"appModuleJob\" :on-install=\"appModuleInstall\" :registry=\"appRegistry\" :access=\"accessPlan\" @php-site-settings=\"openSiteSettings($event, 'php')\" @outbound-settings=\"openOutboundSettings\" />\n"
    },
    {
      "current": "  registryFreshness.reset(); registryLastCheck.value = undefined; registryChecking.value = false; registryRefreshQueued = false;\n",
      "previous": "  registryFreshness.reset(); registryLastCheck.value = undefined; registryChecking.value = false;\n"
    },
    {
      "current": "function checkRegistryUpdates() {\n  if (registryChecking.value || registryRefreshQueued) return;\n  void refresh(true);\n}\n",
      "previous": "async function checkRegistryUpdates() {\n  if (registryChecking.value) return;\n  registryChecking.value = true;\n  const ticket = registryFreshness.begin(\"check\");\n  try {\n    if (!applyRegistryRead(ticket, await api<AppRegistry>(\"/app-registry?refresh=1\"))) return;\n    if (appRegistry.value.source.stale) ElMessage.warning(\"仓库检查失败，当前显示已验签缓存；尚未确认最新版本\");\n    else ElMessage.success(`已检查 GitHub 应用目录，${registryUpdates.value} 个应用有新版`);\n  } catch (e) {\n    if (!failRegistryRead(ticket, (e as Error).message)) return;\n    ElMessage.error((e as Error).message);\n  } finally { if (registryFreshness.isCurrentCheck(ticket)) registryChecking.value = false; }\n}\n"
    },
    {
      "current": "        .then((d) => {\n          if (!d || !registryTicket || !applyRegistryRead(registryTicket, d) || registryTicket.kind !== \"check\") return;\n          if (d.source.stale) ElMessage.warning(\"仓库检查失败，当前显示已验签缓存；尚未确认最新版本\");\n          else ElMessage.success(`已检查 GitHub 应用目录，${registryUpdates.value} 个应用有新版`);\n        })\n        .catch((e) => {\n          inventoryFailed = true;\n          if (epoch !== accessEpoch) return;\n          if (registryTicket && failRegistryRead(registryTicket, e.message) && registryTicket.kind === \"check\") ElMessage.error(e.message);\n",
      "previous": "        .then((d) => { if (d && registryTicket) applyRegistryRead(registryTicket, d); })\n        .catch((e) => {\n          inventoryFailed = true;\n          if (epoch !== accessEpoch) return;\n          if (registryTicket) failRegistryRead(registryTicket, e.message);\n"
    },
    {
      "current": "import { registryNginxIngressLabel, registryVersionLabel, verifiedRegistryNginxIngress } from \"./registryVersionLabel\";\n",
      "previous": "import { registryNginxIngressLabel, registryVersionLabel } from \"./registryVersionLabel\";\n"
    },
    {
      "current": "};\nconst canManageRegistryNginxIngress = computed(() =>\n  canReadPath(accessPlan.value, \"/runtimes/nginx/inspection\") && !!verifiedRegistryNginxIngress(runtimes.value));\n",
      "previous": "};\n"
    },
    {
      "current": "    if (storeStatus.value === \"installed\" && !status?.installed &&\n        !(app.id === \"nginx\" && app.provider === \"runtime\" && canManageRegistryNginxIngress.value)) return false;\n",
      "previous": "    if (storeStatus.value === \"installed\" && !status?.installed) return false;\n"
    },
    {
      "current": "        .catch((e) => { inventoryFailed = true; inventoryErrors.push(e.message); })\n        // Both endpoints share the executor's software inventory lock.\n        .then(() => epoch === accessEpoch && registryTicket\n          ? permittedRead<AppRegistry>(forceRegistry === true ? \"/app-registry?refresh=1\" : \"/app-registry\")\n          : undefined)\n",
      "previous": "        .catch((e) => { inventoryFailed = true; inventoryErrors.push(e.message); }),\n      permittedRead<AppRegistry>(forceRegistry === true ? \"/app-registry?refresh=1\" : \"/app-registry\")\n"
    },
    {
      "current": "                  >{{ pendingRegistrySecurity(app.target) && !registryStatus(app.id)?.installed ? '等待原请求' : securityRecoveryBlocked(app.target) ? '等待恢复核对' : registryStatus(app.id)?.state_known === false ? '状态待核对' : registryInstalling.includes(app.id) ? '验签与提交中' : registryStatus(app.id)?.installed ? '打开管理' : registryStatus(app.id)?.supported === false && app.stage === 'ready' ? registryUnavailableLabel(registryStatus(app.id)) : app.stage === 'ready' ? (registryComposeNotice(app.provider, registryStatus(app.id))?.label || '安装') : app.stage === 'integration' ? '接入中' : '实现中' }}</el-button>\n                  <el-button v-if=\"app.id === 'nginx' && app.provider === 'runtime' && !registryStatus(app.id)?.installed && canManageRegistryNginxIngress\"\n                    @click=\"openRegistryApp(app)\">管理当前 Nginx</el-button>\n",
      "previous": "                  >{{ pendingRegistrySecurity(app.target) && !registryStatus(app.id)?.installed ? '等待原请求' : securityRecoveryBlocked(app.target) ? '等待恢复核对' : registryStatus(app.id)?.state_known === false ? '状态待核对' : registryInstalling.includes(app.id) ? '验签与提交中' : registryStatus(app.id)?.installed ? '打开管理' : registryStatus(app.id)?.supported === false && app.stage === 'ready' ? registryUnavailableLabel(registryStatus(app.id)) : app.stage === 'ready' ? (registryComposeNotice(app.provider, registryStatus(app.id))?.label || '安装') : app.stage === 'integration' ? '接入中' : '实现中' }}</el-button>\n"
    },
    {
      "current": "  pendingDiskDirectory.value = undefined;\n  cancelAppModuleLoad();",
      "previous": "  cancelAppModuleLoad();"
    },
    {
      "current": "const pendingDiskDirectory = ref<{ path: string; epoch: number }>();\nconst securityManager",
      "previous": "const securityManager"
    },
    {
      "current": "            :can-read-configuration=\"unscopedAdministrator\"\n            @site=\"openSiteSettings",
      "previous": "            @site=\"openSiteSettings"
    }
  ]
};
export function beforeStoreNginxManage(file, text) {
 return beforeExactStoreChange(file, text, storeNginxManageBaseline);
}
export const phpWorkspaceOpenBaseline = {
  "file": "web/src/App.vue",
  "current_sha256": "7b12c672f81828d8da3b606d18290536468e55a45ebcc3769cc7dbe811bd7a9d",
  "previous_sha256": "ee6cdf68983d87d70ff14c8a3f285eb287e31299e1126e1372df242941fc3a6e",
  "changes": [
    {
      "current": "  pendingRedisOpen.value = null;\n  pendingPHPOpen.value = undefined;\n  inventoryRefreshGate.reset();",
      "previous": "  pendingRedisOpen.value = null;\n  inventoryRefreshGate.reset();"
    },
    {
      "current": "const pendingRedisOpen = ref<number | null>(null);\nconst pendingPHPOpen = ref<{ id: string; epoch: number; initialTab: \"overview\" | \"extensions\" }>();",
      "previous": "const pendingRedisOpen = ref<number | null>(null);"
    },
    {
      "current": "  pendingPHPOpen.value = { id: selected.id, epoch: accessEpoch, initialTab: \"overview\" };",
      "previous": "  if (!extensionManager.value) { ElMessage.info(\"PHP 工作台正在加载，请稍后重试\"); return; }\n  void extensionManager.value.inspect(selected.id, \"overview\");"
    },
    {
      "current": "  else if (family === \"php\") pendingPHPOpen.value = { id, epoch: accessEpoch, initialTab: \"extensions\" };",
      "previous": "  else if (family === \"php\") extensionManager.value?.inspect(id);"
    },
    {
      "current": "watch([extensionManager, view, pendingPHPOpen, () => canReadPath(accessPlan.value, \"/runtimes\")] as const,\n  ([manager, target, request, permitted]) => {\n    if (!request) return;\n    if (!permitted || target !== \"runtimes\" || request.epoch !== accessEpoch) {\n      pendingPHPOpen.value = undefined;\n      return;\n    }\n    if (!manager) return;\n    pendingPHPOpen.value = undefined;\n    if (runtimes.value.installed.some(runtime => runtime.family === \"php\" && runtime.id === request.id &&\n        (runtime.status === \"installed\" || runtime.status === \"verified_base\"))) {\n      void manager.inspect(request.id, request.initialTab);\n    } else {\n      ElMessage.warning(\"所选 PHP 版本已变化，请刷新后重新打开\");\n    }\n  }, { flush: \"post\" });\nasync function openSiteBackup(siteID = \"\") {",
      "previous": "async function openSiteBackup(siteID = \"\") {"
    }
  ]
};
export function beforePhpWorkspaceOpen(file, text) {
 return beforeExactStoreChange(file, text, phpWorkspaceOpenBaseline);
}
export const dockerWorkspaceOpenBaseline = {
  "file": "web/src/App.vue",
  "current_sha256": "53558bd805ccbc09da99019fbc59494780f16d888d45d9abbb20b9ea4e881b52",
  "previous_sha256": "7b12c672f81828d8da3b606d18290536468e55a45ebcc3769cc7dbe811bd7a9d",
  "changes": [
    {
      "current": "  pendingDockerOpen.value = undefined;\n  pendingRedisOpen.value = null;\n  pendingPHPOpen.value = undefined;",
      "previous": "  pendingRedisOpen.value = null;\n  pendingPHPOpen.value = undefined;"
    },
    {
      "current": "const dockerManager = ref<InstanceType<typeof DockerManager> | null>(null);\ntype DockerWorkspace = { id: string; target: string; name: string };\nconst pendingDockerOpen = ref<{ app?: DockerWorkspace; epoch: number }>();",
      "previous": "const dockerManager = ref<InstanceType<typeof DockerManager> | null>(null);"
    },
    {
      "current": "      openStoreDockerWorkspace(app && { id: app.id, target: app.target, name: registryName(app) });",
      "previous": "      void dockerManager.value?.open(app && { id: app.id, target: app.target, name: registryName(app) });"
    },
    {
      "current": "    openStoreDockerWorkspace({ id: app.id, target: app.target, name: registryName(app) });\n  }\n  else if (app.manage_route === \"docker\") openStoreDockerWorkspace();",
      "previous": "    void dockerManager.value?.open({ id: app.id, target: app.target, name: registryName(app) });\n  }\n  else if (app.manage_route === \"docker\") void dockerManager.value?.open();"
    },
    {
      "current": "    else if (app.provider === \"compose\") openStoreDockerWorkspace({ id: app.id, target: app.target, name: registryName(app) });",
      "previous": "    else if (app.provider === \"compose\") void dockerManager.value?.open({ id: app.id, target: app.target, name: registryName(app) });"
    },
    {
      "current": "function openStoreDockerWorkspace(app?: DockerWorkspace) {\n  if (view.value !== \"runtimes\" || !canOpenAppModule(accessPlan.value, \"docker-manager\")) return;\n  pendingDockerOpen.value = { app, epoch: accessEpoch };\n}\nwatch([dockerManager, view, pendingDockerOpen, () => canOpenAppModule(accessPlan.value, \"docker-manager\")] as const,\n  ([manager, target, request, permitted]) => {\n    if (!request) return;\n    if (!permitted || target !== \"runtimes\" || request.epoch !== accessEpoch) {\n      pendingDockerOpen.value = undefined;\n      return;\n    }\n    if (manager) {\n      pendingDockerOpen.value = undefined;\n      void manager.open(request.app);\n    }\n  }, { flush: \"post\" });\nwatch([extensionManager, view, pendingPHPOpen, () => canReadPath(accessPlan.value, \"/runtimes\")] as const,",
      "previous": "watch([extensionManager, view, pendingPHPOpen, () => canReadPath(accessPlan.value, \"/runtimes\")] as const,"
    }
  ]
};
export function beforeDockerWorkspaceOpen(file, text) {
 return beforeExactStoreChange(file, text, dockerWorkspaceOpenBaseline);
}
export const mysqlWorkspaceOpenBaseline = {
  "file": "web/src/App.vue",
  "current_sha256": "1e3fb7cb6eeaf6b09de454ad4cd0cf653cc934cef25dc10a4da044054688f177",
  "previous_sha256": "53558bd805ccbc09da99019fbc59494780f16d888d45d9abbb20b9ea4e881b52",
  "changes": [
    {
      "current": "  pendingDockerOpen.value = undefined;\n  pendingMySQLOpen.value = undefined;\n  pendingRedisOpen.value = null;",
      "previous": "  pendingDockerOpen.value = undefined;\n  pendingRedisOpen.value = null;"
    },
    {
      "current": "const pendingPHPOpen = ref<{ id: string; epoch: number; initialTab: \"overview\" | \"extensions\" }>();\nconst pendingMySQLOpen = ref<{ id: string; epoch: number }>();",
      "previous": "const pendingPHPOpen = ref<{ id: string; epoch: number; initialTab: \"overview\" | \"extensions\" }>();"
    },
    {
      "current": "    const installedVersion = registryStatus(app.id)?.installed_runtime_version;\n    const installed = runtimes.value.installed.find(item => item.family === \"mysql\" && item.version === installedVersion);\n    pendingMySQLOpen.value = { id: installed?.id || app.target, epoch: accessEpoch };",
      "previous": "    if (!mysqlRuntimeManager.value) { ElMessage.info(\"MySQL 工作台正在加载，请稍后重试\"); return; }\n    const installedVersion = registryStatus(app.id)?.installed_runtime_version;\n    const installed = runtimes.value.installed.find(item => item.family === \"mysql\" && item.version === installedVersion);\n    mysqlRuntimeManager.value.inspect(installed?.id || app.target);"
    },
    {
      "current": "    if (canOpenView(accessPlan.value, \"databases\")) pendingMySQLOpen.value = { id, epoch: accessEpoch };",
      "previous": "    if (canOpenView(accessPlan.value, \"databases\")) mysqlRuntimeManager.value?.inspect(id);"
    },
    {
      "current": "watch([mysqlRuntimeManager, view, pendingMySQLOpen, () => canOpenView(accessPlan.value, \"databases\")] as const,\n  ([manager, target, request, permitted]) => {\n    if (!request) return;\n    if (!permitted || target !== \"runtimes\" || request.epoch !== accessEpoch) {\n      pendingMySQLOpen.value = undefined;\n      return;\n    }\n    if (manager) {\n      pendingMySQLOpen.value = undefined;\n      manager.inspect(request.id);\n    }\n  }, { flush: \"post\" });\nasync function openSiteBackup(siteID = \"\") {",
      "previous": "async function openSiteBackup(siteID = \"\") {"
    }
  ]
};
export function beforeMySQLWorkspaceOpen(file, text) {
 return beforeExactStoreChange(file, text, mysqlWorkspaceOpenBaseline);
}
export const mysqlStorageMoveBaseline = {
  "web/src/App.vue": {
    "file": "web/src/App.vue",
    "previous_sha256": "1e3fb7cb6eeaf6b09de454ad4cd0cf653cc934cef25dc10a4da044054688f177",
    "current_sha256": "9c2877c142e8578032ad868b5302edd27b8c0f3702eb080387b56a59f172af2a",
    "changes": [
      {
        "previous": "change_instance_port: \"修改 MySQL 端口\",\n",
        "current": "change_instance_port: \"修改 MySQL 端口\",\nmove_instance_storage: \"迁移 MySQL 数据目录\",\n"
      }
    ]
  },
  "internal/executor/program_upgrade_queues_linux.go": {
    "file": "internal/executor/program_upgrade_queues_linux.go",
    "previous_sha256": "02dcbb68fcf7260dc2168f9681e2d455958a725ce892bcf9a2f37744605fd117",
    "current_sha256": "6bb5b1ca819d43fb691e39dbb325fb0081766c4a2e1fd4d55cafa02ac2789342",
    "changes": [
      {
        "previous": "\"panel-mysql-job@\", \"panel-mariadb-init@\"",
        "current": "\"panel-mysql-job@\", \"panel-mysql-storage-job-\", \"panel-mariadb-init@\""
      }
    ]
  }
};
export function beforeMySQLStorageMove(file, text) {
 const baseline = mysqlStorageMoveBaseline[file];
 return baseline ? beforeExactStoreChange(file, text, baseline) : text;
}
export const programQueueBudgetBaseline = {
  "file": "internal/executor/program_upgrade_queues_linux.go",
  "previous_sha256": "6bb5b1ca819d43fb691e39dbb325fb0081766c4a2e1fd4d55cafa02ac2789342",
  "current_sha256": "a946436ca81541547a969b36ea2bb8fe7332be5bc22c5ee7b7b388a77ff7e4b3",
  "changes": [
    {
      "current": "// always pass nil and retain their complete pending-copy refusal.\nfunc checkCompleteProgramUpgradeQueues(remoteReader func(*Service) error) error {\n\t// Ordinary upgrades require two complete observations of each Root queue.\n\t// Allow time for signed catalog validation and native inventory on small\n\t// hosts. Offline recovery retains its existing admission window.\n\twindow := 5 * time.Second\n\tif remoteReader == nil {\n\t\twindow = 20 * time.Second\n\t}\n\tif err := checkLegacyProgramUpgradeQueuesWithRemoteReader(remoteReader, window); err != nil {\n\t\tif remoteReader == nil && errors.Is(err, context.DeadlineExceeded) {\n\t\t\treturn errors.New(\"原生任务预检在限定时间内未完成，保留原记录并拒绝升级\")\n\t\t}\n\t\treturn err\n\t}\n",
      "previous": "// always pass nil and retain their complete pending-copy refusal.\nfunc checkCompleteProgramUpgradeQueues(remoteReader func(*Service) error) error {\n\tif err := checkLegacyProgramUpgradeQueuesWithRemoteReader(remoteReader); err != nil {\n\t\treturn err\n\t}\n"
    },
    {
      "current": "// they never pass a general native-unit prefix or selected-ID exemption here.\nfunc checkLegacyProgramUpgradeQueues() error {\n\treturn checkLegacyProgramUpgradeQueuesWithRemoteReader(nil, 5*time.Second)\n}\n\nfunc checkLegacyProgramUpgradeQueuesWithRemoteReader(remoteReader func(*Service) error, window time.Duration) (err error) {\n\tif os.Geteuid() != 0 {\n\t\treturn errors.New(\"program queue preflight requires root\")\n\t}\n\tctx, cancel := context.WithTimeout(context.Background(), window)\n\tdefer cancel()\n\t// Readers can return a domain-specific refusal after their context has\n\t// expired, so carry the deadline independently to the ordinary installer.\n\tdefer func() {\n\t\tif remoteReader == nil && window > 5*time.Second && errors.Is(ctx.Err(), context.DeadlineExceeded) {\n\t\t\terr = errors.Join(context.DeadlineExceeded, err)\n\t\t}\n\t}()\n\tcoreQueue := func() error {\n\t\treader, err := openDiskHostCoreReader()\n",
      "previous": "// they never pass a general native-unit prefix or selected-ID exemption here.\nfunc checkLegacyProgramUpgradeQueues() error {\n\treturn checkLegacyProgramUpgradeQueuesWithRemoteReader(nil)\n}\n\nfunc checkLegacyProgramUpgradeQueuesWithRemoteReader(remoteReader func(*Service) error) error {\n\tif os.Geteuid() != 0 {\n\t\treturn errors.New(\"program queue preflight requires root\")\n\t}\n\tctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)\n\tdefer cancel()\n\tcoreQueue := func() error {\n\t\treader, err := openDiskHostCoreReader()\n"
    }
  ]
};
export function beforeProgramQueueBudget(file, text) {
 return beforeExactStoreChange(file, text, programQueueBudgetBaseline);
}
export const memcachedUpgradeObservationBaseline = {
  "file": "internal/executor/program_upgrade_queues_linux.go",
  "previous_sha256": "a946436ca81541547a969b36ea2bb8fe7332be5bc22c5ee7b7b388a77ff7e4b3",
  "current_sha256": "41765842a2ae53c7ab820eaeea077f54ad74f3ff3819a267f6e2c542069fac20",
  "changes": [
    {
      "current": "\t// Another read-only executor check can briefly hold this exclusive lock.\n\t// Only ordinary upgrades wait; offline recovery and application mutations\n\t// retain their existing immediate admission behavior.\n\tvar memcachedLockWait time.Duration\n\tif remoteReader == nil && window > 5*time.Second {\n\t\tmemcachedLockWait = 1500 * time.Millisecond\n\t}\n",
      "previous": ""
    },
    {
      "current": "\tif err := checkMemcachedRootTransactionsWithLockWait(ctx, memcachedLockWait); err != nil {\n\t\treturn err\n\t}\n\tif err := productionRabbitMQMigrationStore().check(ctx); err != nil {\n\t\treturn err\n\t}\n\tif err := checkProgramUpgradeNativeUnits(ctx, programQueueCommand); err != nil {\n\t\treturn err\n\t}\n\t// Native commands cannot turn an earlier filesystem snapshot into a lease.\n\t// Recheck both authorities before returning; installer repeats under locks\n\t// and after strict stops. No claim covers a hostile root ignoring leases.\n\tif err := checkProgramUpgradeQueuesWithRemoteReader(ctx, \"/\", remoteReader); err != nil {\n\t\treturn err\n\t}\n\tif err := diskjob.CheckRootJobs(); err != nil {\n\t\treturn err\n\t}\n\tif err := checkMemcachedRootTransactionsWithLockWait(ctx, memcachedLockWait); err != nil {\n",
      "previous": "\tif err := checkMemcachedRootTransactions(ctx); err != nil {\n\t\treturn err\n\t}\n\tif err := productionRabbitMQMigrationStore().check(ctx); err != nil {\n\t\treturn err\n\t}\n\tif err := checkProgramUpgradeNativeUnits(ctx, programQueueCommand); err != nil {\n\t\treturn err\n\t}\n\t// Native commands cannot turn an earlier filesystem snapshot into a lease.\n\t// Recheck both authorities before returning; installer repeats under locks\n\t// and after strict stops. No claim covers a hostile root ignoring leases.\n\tif err := checkProgramUpgradeQueuesWithRemoteReader(ctx, \"/\", remoteReader); err != nil {\n\t\treturn err\n\t}\n\tif err := diskjob.CheckRootJobs(); err != nil {\n\t\treturn err\n\t}\n\tif err := checkMemcachedRootTransactions(ctx); err != nil {\n"
    }
  ]
};
export function beforeMemcachedUpgradeObservation(file, text) {
 return beforeExactStoreChange(file, text, memcachedUpgradeObservationBaseline);
}
// The redesigned store can be reversed independently of earlier lifecycle,
// registry and workspace changes. No historical hash is regenerated.
const storeDesignBytes=readFileSync(new URL('./store-workspace-design-baseline.json',import.meta.url));
assert.equal(createHash('sha256').update(storeDesignBytes).digest('hex'),"7bb94c39ed0de46bad70711a051a7fc7178022398544421000136c08087a3347");
export const storeWorkspaceDesignBaseline=JSON.parse(storeDesignBytes);
export const panelShellBaseline = JSON.parse(readFileSync(new URL('./panel-shell-1045-baseline.json', import.meta.url), 'utf8'));
export const siteLimitsShell = JSON.parse(readFileSync(new URL('./site-limits-baseline.json',import.meta.url),'utf8'));
export const quotaShell = {
 file: siteLimitsShell.file,
 current_sha256: 'ed6914db81c18fe60390e35515d2e7601b46df61f3d8f20b4a355a89c06d7856',
 changes: [{current: '          :can-manage-quota="unscopedAdministrator"\n', previous: ''}]
};
export function beforeQuota(file,text) {
 return beforeExactStoreChange(file,text,quotaShell);
}
export function beforeSiteLimits(file,text) {
 text=beforeQuota(file,text);
 return beforeExactStoreChange(file,text,siteLimitsShell);
}
export const qingyaShell = JSON.parse(readFileSync(new URL('./qingya-shell-baseline.json', import.meta.url),'utf8'));
export function beforeQingya(file,text) {
 text=beforeSiteLimits(file,text);
 if(file!==qingyaShell.file || !text.includes('import ThemeCenter from'))return text;
 return beforeExactStoreChange(file,text,qingyaShell);
}
export function beforePanelShell(file, text) {
 text=beforeQingya(file,text);
 if (!text.includes('function startRefresh(epoch: number, forceRegistry: boolean, background: boolean)')) return text;
 return beforeExactStoreChange(file, text, panelShellBaseline);
}
export function beforeStoreWorkspaceDesign(file,text) {
 return beforeExactStoreChange(file,text,storeWorkspaceDesignBaseline);
}
export function reverseIntegration(file,text) {
 text=beforePanelShell(file,text);
 text=beforeStoreWorkspaceDesign(file,text);
 text=beforeMemcachedUpgradeObservation(file,text);
 text=beforeProgramQueueBudget(file,text);
 text=beforeMySQLStorageMove(file,text);
 text=beforeMySQLWorkspaceOpen(file,text);
 text=beforeDockerWorkspaceOpen(file,text);
 text=beforePhpWorkspaceOpen(file,text);
 text=beforeStoreNginxManage(file,text);
 text=beforeRegistryHealthBadge(file,text);
 text=beforeWafWorkspace(file,text);
 text=beforeStoreModulePrerequisite(file,text);
 text=beforeStoreNginxIngress(file,text);
 text=beforeStoreComposeNotice(file,text);
 text=beforeStoreComposeReadiness(file,text);
 text=beforePHPNovemberRelease(file,text);
 if(file==='web/src/App.vue')text=beforeLocalStoreApp(text);
 // Historical tests spell the same immutable Node executable as an absolute
 // macOS path. Recognize that presentation only while the actual portable
 // declaration remains; exact reverse hunks still reject every missing gate.
 if(file==='packaging/build-release.sh' && text.includes('NODE_BIN="$(command -v node)"')) text=text.replaceAll('/opt/homebrew/bin/node','"$NODE_BIN"').replaceAll('/opt/homebrew/bin/npm','"$NPM_BIN"');
 const plan=data.files[file];assert(plan,'unknown integration baseline file');
 if(plan.combined_commands) for(const command of plan.combined_commands) assert.equal(text.split(command).length,2,'missing, changed or duplicated actual build command');
 assert.equal(typeof text,'string');
 for(const hunk of plan.hunks){
  assert(hunk.combined && hunk.historical && hunk.combined!==hunk.historical);
  assert.equal(text.split(hunk.combined).length,2,'missing, changed or duplicated integrated source hunk: '+file);
  text=text.replace(hunk.combined,()=>hunk.historical);
 }
 return text;
}
