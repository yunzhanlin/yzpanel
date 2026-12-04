<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { formatPanelDateTime } from "./panelTime";
import { randomId } from "./randomId";
import { wafIPRange } from "./wafIPRange";
import type { WafSiteChoice } from "./wafSites";
import type { WafOperations, WafRegionalRule, WafTimedBan } from "./wafOperations";

type Region = { id: string; province: string; city?: string };
const props = defineProps<{
  mode: "bans" | "regions";
  modelValue?: WafOperations;
  applied?: WafOperations;
  sites: WafSiteChoice[];
  available: boolean;
  disabled: boolean;
  active: boolean;
  prefill?: { ip: string; site: string };
  loadRegions: () => Promise<{ release: string; regions: Region[] }>;
}>();
const emit = defineEmits<{ "update:modelValue": [value: WafOperations] }>();
const site = ref("");
const ip = ref("");
const minutes = ref(60);
const selectedAreas = ref<string[]>([]);
const action = ref<"block" | "observe">("observe");
const editID = ref("");
const currentTime = ref(Date.now());
const regions = ref<Region[]>([]);
const release = ref("");
const regionBusy = ref(false);
const regionError = ref("");
const bans = computed(() => [...(props.modelValue?.temporary_bans ?? [])].reverse());
const rules = computed(() => props.modelValue?.regions ?? []);
const siteLabel = (id?: string) => id ? (props.sites.find(item => item.id === id)?.domain ?? id) : "所有受管防护站点";
const regionLabels = computed(() => new Map(regions.value.map(item => [
  item.id, item.city ? [item.province, item.city].join(" / ") : item.province,
])));
const deadline = (row: WafTimedBan) => Date.parse(row.expires_at);
const savedBan = (id: string) => props.applied?.temporary_bans?.find(row => row.id === id);
const savedRule = (row: WafRegionalRule) => JSON.stringify(row) === JSON.stringify(props.applied?.regions?.find(item => item.id === row.id));

function banState(row: WafTimedBan) {
  const saved = savedBan(row.id);
  if (!saved) return "待应用";
  if (row.revoked && !saved.revoked) return "解封待应用";
  if (row.revoked) return "已解封";
  return deadline(row) <= currentTime.value ? "已到期" : "生效配置";
}
function changeBans(rows: WafTimedBan[]) {
  emit("update:modelValue", { ...props.modelValue, temporary_bans: rows.length ? rows : undefined });
}
function addBan() {
  if (!props.sites.some(item => item.id === site.value)) return ElMessage.warning("请选择受管 Nginx 站点。");
  let address: string;
  try { address = wafIPRange(ip.value, ip.value)[0]!.split("/")[0]!; }
  catch { return ElMessage.warning("请输入单个有效 IPv4 或 IPv6 地址。"); }
  if (bans.value.length >= 256) return ElMessage.warning("封禁记录已达 256 条，请先移除已结束的记录。");
  const expires = new Date(Math.floor(Date.now() / 1000) * 1000 + minutes.value * 60_000).toISOString().replace(".000Z", "Z");
  const row: WafTimedBan = { id: randomId().replaceAll("-", ""), site_id: site.value, ip: address, expires_at: expires };
  changeBans([...(props.modelValue?.temporary_bans ?? []), row]);
  ip.value = "";
}
function revokeBan(row: WafTimedBan) {
  if (!savedBan(row.id)) return removeBan(row);
  changeBans((props.modelValue?.temporary_bans ?? []).map(item => item.id === row.id ? { ...item, revoked: true } : item));
}
function removeBan(row: WafTimedBan) {
  changeBans((props.modelValue?.temporary_bans ?? []).filter(item => item.id !== row.id));
}
async function loadCatalogue() {
  if (regionBusy.value || !props.available) return;
  regionBusy.value = true;
  regionError.value = "";
  try {
    const result = await props.loadRegions();
    if (!/^[0-9]{4}-[0-9]{2}$/.test(result.release) || !Array.isArray(result.regions) || !result.regions.length) {
      throw new Error("省市目录响应无效。");
    }
    release.value = result.release;
    regions.value = result.regions;
  } catch (error) {
    regionError.value = error instanceof Error ? error.message : "省市目录暂时无法读取。";
  } finally {
    regionBusy.value = false;
  }
}
function resetRule() {
  editID.value = "";
  site.value = "";
  selectedAreas.value = [];
  action.value = "observe";
}
function editRule(row: WafRegionalRule) {
  editID.value = row.id;
  site.value = row.site_id ?? "";
  selectedAreas.value = [...row.areas];
  action.value = row.action;
}
function changeRules(rows: WafRegionalRule[]) {
  emit("update:modelValue", { ...props.modelValue, region_release: release.value, regions: rows.length ? rows : undefined });
}
function saveRule() {
  if (!release.value || !selectedAreas.value.length || selectedAreas.value.length > 16) return;
  if (site.value && !props.sites.some(item => item.id === site.value)) return ElMessage.warning("请选择受管 Nginx 站点。");
  if (!editID.value && rules.value.length >= 16) return ElMessage.warning("省市限制最多支持 16 条规则。");
  const original = rules.value.find(row => row.id === editID.value);
  const row: WafRegionalRule = {
    id: original?.id ?? randomId().replaceAll("-", ""),
    ...(site.value ? { site_id: site.value } : {}),
    areas: [...selectedAreas.value].sort(),
    action: action.value,
    enabled: original?.enabled ?? true,
  };
  changeRules(original ? rules.value.map(item => item.id === row.id ? row : item) : [...rules.value, row]);
  resetRule();
}

watch(() => props.prefill, value => {
  if (props.mode !== "bans" || !value) return;
  ip.value = value.ip;
  site.value = value.site;
}, { immediate: true });

watch([() => props.active, () => props.available], ([active, available], _, onCleanup) => {
  if (!active || !available) return;
  if (props.mode === "regions") {
    if (!regions.value.length) void loadCatalogue();
    return;
  }
  currentTime.value = Date.now();
  const timer = window.setInterval(() => { currentTime.value = Date.now(); }, 1_000);
  onCleanup(() => window.clearInterval(timer));
}, { immediate: true });
</script>

<template>
  <section class="waf-operations">
    <h3>{{ mode === 'bans' ? '临时封禁' : '国内省市限制' }}</h3>
    <el-alert v-if="!available" type="info" :closable="false" title="请在软件商店更新 Nginx 请求防火墙，启用此功能。" />
    <template v-else-if="mode === 'bans'">
      <p>按站点封禁单个 IP。保存并应用后生效，到期由 Nginx 自动放行。永久 IP 黑名单仍按原策略处理。</p>
      <el-form label-position="top" class="operations-form" @submit.prevent="addBan">
        <el-form-item label="受管站点">
          <el-select v-model="site" filterable :disabled="disabled">
            <el-option v-for="item in sites" :key="item.id" :label="item.domain" :value="item.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="IP 地址">
          <el-input v-model="ip" placeholder="IPv4 或 IPv6" :disabled="disabled" maxlength="45" />
        </el-form-item>
        <el-form-item label="封禁时长">
          <el-select v-model="minutes" :disabled="disabled">
            <el-option label="15 分钟" :value="15" />
            <el-option label="1 小时" :value="60" />
            <el-option label="24 小时" :value="1440" />
            <el-option label="7 天" :value="10080" />
          </el-select>
        </el-form-item>
        <el-button native-type="submit" type="primary" :disabled="disabled || !site || !ip.trim()">加入封禁草稿</el-button>
      </el-form>
      <el-table :data="bans" row-key="id" empty-text="暂无临时封禁">
        <el-table-column label="站点" min-width="155"><template #default="{ row }">{{ siteLabel(row.site_id) }}</template></el-table-column>
        <el-table-column prop="ip" label="生效客户端 IP" min-width="165" />
        <el-table-column label="到期时间" min-width="165"><template #default="{ row }">{{ formatPanelDateTime(row.expires_at) }}</template></el-table-column>
        <el-table-column label="状态" width="130"><template #default="{ row }">{{ banState(row) }}</template></el-table-column>
        <el-table-column label="操作" width="135">
          <template #default="{ row }">
            <el-button v-if="!savedBan(row.id) || savedBan(row.id)?.revoked || deadline(row) <= currentTime" link type="primary" :disabled="disabled" @click="removeBan(row)">移除记录</el-button>
            <el-button v-else-if="!row.revoked" link type="primary" :disabled="disabled" @click="revokeBan(row)">加入解封草稿</el-button>
          </template>
        </el-table-column>
      </el-table>
    </template>
    <template v-else>
      <p>对选定站点按归属省份或城市拦截或记录请求。拦截返回 HTTP 403。省份包含该省已覆盖的城市。<a href="https://db-ip.com/db/lite.php" target="_blank" rel="noopener noreferrer">DB-IP City Lite，CC BY 4.0</a><span v-if="release"> · {{ release }}</span></p>
      <el-alert v-if="regionError" type="error" :closable="false" :title="regionError" />
      <el-button v-if="regionError" :loading="regionBusy" @click="loadCatalogue">重新读取地区目录</el-button>
      <el-form v-loading="regionBusy" label-position="top" class="operations-form" @submit.prevent="saveRule">
        <el-form-item label="策略范围">
          <el-select v-model="site" filterable :empty-values="[null, undefined]" :disabled="disabled">
            <el-option label="所有受管防护站点" value="" />
            <el-option v-for="item in sites" :key="item.id" :label="item.domain" :value="item.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="省份或城市">
          <el-select v-model="selectedAreas" multiple filterable collapse-tags collapse-tags-tooltip :multiple-limit="16" :disabled="disabled || !release">
            <el-option v-for="[id, label] in regionLabels" :key="id" :label="label" :value="id" />
          </el-select>
        </el-form-item>
        <el-form-item label="命中动作">
          <el-select v-model="action" :disabled="disabled">
            <el-option label="观察并记录" value="observe" />
            <el-option label="拦截并记录" value="block" />
          </el-select>
        </el-form-item>
        <div class="operations-buttons">
          <el-button native-type="submit" type="primary" :disabled="disabled || !release || !selectedAreas.length">{{ editID ? '保存规则草稿' : '添加规则草稿' }}</el-button>
          <el-button v-if="editID" @click="resetRule">取消编辑</el-button>
        </div>
      </el-form>
      <el-table :data="rules" row-key="id" empty-text="暂无省市规则">
        <el-table-column label="站点" min-width="160"><template #default="{ row }">{{ siteLabel(row.site_id) }}</template></el-table-column>
        <el-table-column label="地区" min-width="220" show-overflow-tooltip><template #default="{ row }">{{ row.areas.map((id: string) => regionLabels.get(id) ?? id).join('、') }}</template></el-table-column>
        <el-table-column label="动作" width="90"><template #default="{ row }">{{ row.action === 'block' ? '拦截' : '观察' }}</template></el-table-column>
        <el-table-column label="状态" width="100"><template #default="{ row }">{{ savedRule(row) ? (row.enabled ? '已启用' : '已停用') : '待应用' }}</template></el-table-column>
        <el-table-column label="操作" width="170">
          <template #default="{ row }">
            <el-button link type="primary" :disabled="disabled || !release" @click="editRule(row)">编辑</el-button>
            <el-button link type="primary" :disabled="disabled || !release" @click="changeRules(rules.map(item => item.id === row.id ? { ...item, enabled: !item.enabled } : item))">{{ row.enabled ? '停用' : '启用' }}</el-button>
            <el-button link type="danger" :disabled="disabled || !release" @click="changeRules(rules.filter(item => item.id !== row.id)); if (editID === row.id) resetRule()">移除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </template>
  </section>
</template>

<style scoped>
.waf-operations { padding: 18px; border: 1px solid var(--el-border-color-light); border-radius: 10px; }
.waf-operations h3 { margin: 0 0 8px; }
.waf-operations p { color: var(--el-text-color-regular); margin: 0 0 16px; line-height: 1.6; }
.waf-operations a { color: var(--el-color-primary); }
.operations-form { display: grid; grid-template-columns: minmax(155px, 1fr) minmax(165px, 1.35fr) minmax(125px, .8fr) auto; gap: 12px; align-items: end; margin: 0 0 16px; }
.operations-form .el-form-item { margin: 0; }
.operations-form .el-select { width: 100%; }
@media (max-width: 940px) {
  .operations-form { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 520px) {
  .operations-form { grid-template-columns: 1fr; }
}
</style>
