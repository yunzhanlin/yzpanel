<script setup lang="ts">
import {airy} from './appearance'
import { computed } from "vue";
import { Coin, DataAnalysis, Histogram, Lock, View } from "@element-plus/icons-vue";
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
const family = computed(() => ({ "nginx-waf": "waf", "system-hardening": "hardening", "anti-intrusion": "intrusion", "intrusion-prevention": "intrusion", "docker-manager": "docker", "pm2-manager": "node" }[props.family] || /^(nginx|apache|mysql|mariadb|redis|php|node|docker)-[0-9]/.exec(props.family)?.[1] || props.family));
const icon = computed(() => icons[family.value as keyof typeof icons]);
</script>

<template>
  <span :class="['software-icon', 'software-logo', family]" aria-hidden="true">
    <img v-if="family === 'mysql' || family === 'redis'" :src="family === 'mysql' ? mysqlLogo : redisLogo" alt="" />
    <span v-else-if="family === 'waf'" class="software-security-icon" v-html="wafIcon"></span>
    <el-icon v-else-if="airy && family === 'phpmyadmin'"><Coin/></el-icon>
    <el-icon v-else-if="airy && family === 'website-analytics'"><DataAnalysis/></el-icon>
    <el-icon v-else-if="airy && family === 'website-statistics-v2'"><Histogram/></el-icon>
    <el-icon v-else-if="family === 'hardening'"><Lock /></el-icon>
    <el-icon v-else-if="family === 'intrusion'"><View /></el-icon>
    <svg v-else-if="icon" viewBox="0 0 24 24" focusable="false">
      <path :d="icon.path" />
    </svg>
    <span v-else>{{ family.slice(0, 2).toUpperCase() }}</span>
  </span>
</template>
