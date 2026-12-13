<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { Box, Coin, Connection, DataAnalysis, Document, Histogram, Lock, Message, Monitor, PieChart, Switch, View } from "@element-plus/icons-vue";
import wafIcon from "./assets/bootstrap-icons/shield-fill-check.svg?raw";
import {
  siApache,
  siDocker,
  siMariadb,
  siNginx,
  siNodedotjs,
  siPhp,
  siWordpress,
} from "simple-icons";
import mysqlLogo from "./assets/devicon/mysql-original.svg";
import redisLogo from "./assets/devicon/redis-original.svg";

const props = defineProps<{ family: string }>();
const icons = {
  apache: siApache,
  docker: siDocker,
  mariadb: siMariadb,
  nginx: siNginx,
  node: siNodedotjs,
  php: siPhp,
  wordpress: siWordpress,
} as const;
const aliases = new Map([
  ["nginx-waf", "waf"], ["apache-waf", "waf"], ["system-hardening", "hardening"],
  ["anti-intrusion", "intrusion"], ["intrusion-prevention", "intrusion"],
  ["docker-manager", "docker"], ["pm2-manager", "node"],
]);
const family = computed(() => {
  const id = typeof props.family === "string" ? props.family : "";
  return aliases.get(id) || /^(nginx|apache|mysql|mariadb|redis|php|node|docker)-[0-9]/.exec(id)?.[1] || id;
});
const icon = computed(() => Object.hasOwn(icons, family.value) ? icons[family.value as keyof typeof icons] : null);
const symbols = new Map([
  ["phpmyadmin", Coin], ["mysql", Coin], ["mongodb", Coin], ["redis", Coin],
  ["website-analytics", DataAnalysis], ["website-statistics-v2", Histogram],
  ["disk-analysis", PieChart], ["load-balance", Switch], ["rabbitmq", Message],
  ["hardening", Lock], ["intrusion", View], ["daily-report", Document],
  ["task-manager", Monitor], ["files-sync", Connection],
]);
const failed = ref(false);
watch(family, () => { failed.value = false; });
</script>

<template>
  <span :class="['software-icon', 'software-logo', family]" aria-hidden="true">
    <img v-if="!failed && (family === 'mysql' || family === 'redis')" @error="failed = true" :src="family === 'mysql' ? mysqlLogo : redisLogo" alt="" />
    <span v-else-if="family === 'waf'" class="software-security-icon" v-html="wafIcon"></span>
    <svg v-else-if="icon" viewBox="0 0 24 24" focusable="false">
      <path :d="icon.path" />
    </svg>
    <el-icon v-else><component :is="symbols.get(family) || Box" /></el-icon>
  </span>
</template>
