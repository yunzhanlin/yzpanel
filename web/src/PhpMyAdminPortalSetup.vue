<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { randomId } from "./randomId";

interface Certificate {
  id: string;
  name: string;
  domains: string[];
  not_before: string;
  not_after: string;
}

const props = defineProps<{
  api: <T>(path: string, method?: string, body?: unknown, key?: string) => Promise<T>;
  project: string;
  port: number;
}>();
const emit = defineEmits<{ ready: [site: string]; close: [] }>();
const domain = ref("");
const certificateID = ref("");
const certificates = ref<Certificate[]>([]);
const loading = ref(false);
const submitting = ref(false);
const error = ref("");
let generation = 0;
const objectID = /^[a-f0-9]{32}$/;
const domainPattern = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const hostname = computed(() => domain.value.trim().toLowerCase());
const canUseDomain = computed(() => hostname.value.length <= 253 && domainPattern.test(hostname.value));
const matchesDomain = (pattern: string, name: string) => pattern === name ||
  pattern.startsWith("*.") && name.slice(name.indexOf(".") + 1) === pattern.slice(2);
const available = computed(() => {
  if (!canUseDomain.value) return [];
  const now = Date.now();
  return certificates.value.filter(item => Date.parse(item.not_before) <= now && now < Date.parse(item.not_after) &&
    item.domains.some(pattern => matchesDomain(pattern.toLowerCase(), hostname.value)));
});
watch(available, options => {
  if (!options.some(item => item.id === certificateID.value)) certificateID.value = options.length === 1 ? options[0].id : "";
});
const canSubmit = computed(() => !loading.value && !submitting.value &&
  available.value.some(item => item.id === certificateID.value));
let prior: { body: string; key: string } | undefined;

async function load() {
  const current = ++generation;
  loading.value = true;
  error.value = "";
  certificates.value = [];
  try {
    const result = await props.api<Certificate[]>("/certificates");
    if (current !== generation) return;
    if (!Array.isArray(result)) throw new Error("证书列表无法核对");
    certificates.value = result.filter(item => item && objectID.test(item.id) && typeof item.name === "string" &&
      Array.isArray(item.domains) && item.domains.every(value => typeof value === "string"));
  } catch (cause) {
    if (current === generation) error.value = cause instanceof Error ? cause.message : "读取证书失败";
  } finally {
    if (current === generation) loading.value = false;
  }
}

async function create() {
  if (!canSubmit.value) return;
  const current = ++generation;
  const body = { domain: hostname.value, certificate_id: certificateID.value, expected_port: props.port };
  const encoded = JSON.stringify(body);
  const key = prior?.body === encoded ? prior.key : randomId().replaceAll("-", "");
  prior = { body: encoded, key };
  submitting.value = true;
  error.value = "";
  try {
    const response = await props.api<{ job_id: string }>(`/docker/projects/${props.project}/phpmyadmin-https`, "POST", body, key);
    if (!objectID.test(response.job_id)) throw new Error("入口创建任务无法核对");
    for (let attempt = 0; attempt < 100 && current === generation; attempt++) {
      const job = await props.api<{ id: string; site_id: string; kind: string; state: string; error?: string }>(`/jobs/${response.job_id}`);
      if (current !== generation) return;
      if (job.id !== response.job_id || job.kind !== "create_site" || !objectID.test(job.site_id)) {
        throw new Error("入口创建任务与原请求不符");
      }
      if (job.state === "succeeded") {
        emit("ready", job.site_id);
        return;
      }
      if (!["queued", "running"].includes(job.state)) throw new Error(job.error || "入口创建未完成");
      await new Promise(resolve => setTimeout(resolve, 1250));
    }
    throw new Error("入口仍在创建，请在任务中心核对原任务");
  } catch (cause) {
    if (current === generation) error.value = cause instanceof Error ? cause.message : "无法核对入口创建结果";
  } finally {
    if (current === generation) submitting.value = false;
  }
}

onMounted(load);
onBeforeUnmount(() => { generation++; });
</script>

<template>
  <el-form v-loading="loading" label-position="top" aria-label="创建 phpMyAdmin HTTPS 入口" @submit.prevent="create">
    <p>域名需指向此服务器，并已有覆盖该域名的证书。新入口需要先通过面板授权，再用数据库账号登录。</p>
    <el-alert v-if="error" type="error" :title="error" :closable="false" />
    <el-form-item label="专用域名">
      <el-input v-model="domain" aria-label="phpMyAdmin 专用域名" placeholder="database.example.com"
        :disabled="submitting" maxlength="253" />
    </el-form-item>
    <el-form-item label="HTTPS 证书">
      <el-select v-model="certificateID" aria-label="phpMyAdmin HTTPS 证书" :disabled="submitting || !canUseDomain"
        placeholder="选择覆盖此域名的有效证书">
        <el-option v-for="item in available" :key="item.id" :value="item.id" :label="item.name" />
      </el-select>
      <p v-if="canUseDomain && !loading && !available.length">证书列表中暂无匹配项。导入或签发后可刷新列表。</p>
    </el-form-item>
    <el-button type="primary" native-type="submit" :disabled="!canSubmit" :loading="submitting">创建授权入口</el-button>
    <el-button :disabled="loading || submitting" @click="load">刷新证书</el-button>
    <el-button :disabled="submitting" @click="emit('close')">取消</el-button>
  </el-form>
</template>
