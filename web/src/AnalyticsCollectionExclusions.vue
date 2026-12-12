<script setup lang="ts">
import { onMounted, ref } from "vue";

type Policy = { revision: number; paths: string[]; hosts: string[]; cidrs: string[] };
type API = <T>(path: string, method?: string, body?: unknown) => Promise<T>;
const props = defineProps<{ api: API; site?: string; domain?: string }>();
const endpoint = props.site ? `/analytics/sites/${props.site}/exclusions` : "/analytics/exclusions";
const policy = ref<Policy>();
const paths = ref("");
const hosts = ref("");
const cidrs = ref("");
const busy = ref(false);
const needsRead = ref(false);
const error = ref("");
const saved = ref(false);
const lines = (value: string) => value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);

function show(value: Policy) {
  policy.value = value;
  paths.value = value.paths.join("\n");
  hosts.value = value.hosts.join("\n");
  cidrs.value = value.cidrs.join("\n");
}

async function load() {
  busy.value = true;
  error.value = "";
  saved.value = false;
  try {
    show(await props.api<Policy>(endpoint));
    needsRead.value = false;
  } catch (cause) {
    error.value = (cause as Error).message;
  } finally {
    busy.value = false;
  }
}

async function save() {
  if (!policy.value || busy.value || needsRead.value) return;
  busy.value = true;
  error.value = "";
  saved.value = false;
  try {
    const expected = policy.value.revision;
    const applied = await props.api<Policy>(endpoint, "PUT", {
      revision: expected,
      paths: lines(paths.value), hosts: lines(hosts.value), cidrs: lines(cidrs.value.replaceAll(",", "\n").replaceAll("，", "\n")),
    });
    if (applied.revision !== expected + 1) throw new Error("未能确认保存结果");
    show(applied);
    saved.value = true;
  } catch (cause) {
    error.value = (cause as Error).message;
    needsRead.value = true;
  } finally {
    busy.value = false;
  }
}

onMounted(load);
</script>

<template>
  <section class="collection-exclusions" aria-label="采集排除规则">
    <p v-if="site">适用网站 <strong>{{ domain || site }}</strong>。本站继续应用全局规则，命中任一规则的后续事件和会话画面会被过滤。</p>
    <p v-else>规则应用于所有已开启浏览器采集的网站。命中任一规则的后续事件和会话画面会被过滤。</p>
    <el-alert v-if="error" :title="error" type="error" :closable="false" />
    <div v-if="policy" class="collection-rule-fields">
      <label>
        <strong>排除 URI</strong>
        <span>每行一条。填写路径 /health 或目录 /preview/*，忽略查询参数。</span>
        <textarea v-model="paths" rows="6" maxlength="64000" :disabled="busy" aria-label="排除 URI" />
      </label>
      <label>
        <strong>排除 Host</strong>
        <span>每行一个来源主机名，例如 staging.example.com 或 *.staging.example.com。</span>
        <textarea v-model="hosts" rows="6" maxlength="18000" :disabled="busy" aria-label="排除 Host" />
      </label>
      <label>
        <strong>排除 IP</strong>
        <span>IPv4、IPv6 或 CIDR 可换行或用逗号分隔。仅匹配已核实的客户端地址。</span>
        <textarea v-model="cidrs" rows="6" maxlength="5000" :disabled="busy" aria-label="排除 IP" />
      </label>
    </div>
    <div class="collection-rule-actions">
      <el-button :disabled="busy" @click="load">读取当前规则</el-button>
      <el-button type="primary" :disabled="busy || !policy || needsRead" @click="save">保存排除规则</el-button>
      <span v-if="saved" role="status">排除规则已生效</span>
      <span v-if="needsRead" role="status">重新读取会替换编辑区内容，可先复制尚未保存的规则。</span>
    </div>
  </section>
</template>

<style scoped>
.collection-rule-fields { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(13rem,100%),1fr)); gap: 1rem; margin: 1rem 0; }
.collection-rule-fields label { display: flex; flex-direction: column; gap: .4rem; }
.collection-rule-fields textarea { box-sizing: border-box; width: 100%; min-height: 8rem; resize: vertical; font: inherit; color: inherit; border: 1px solid var(--el-border-color); border-radius: 4px; padding: .5rem; }
.collection-rule-fields span { color: var(--el-text-color-secondary); }
.collection-rule-actions { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
.collection-rule-actions .el-button { margin: 0; }
</style>
