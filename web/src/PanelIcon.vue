<script setup lang="ts">
import { computed } from "vue";
import { siDocker } from "simple-icons";
const docker = "data:image/svg+xml," + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="'+siDocker.path+'"/></svg>');
import brand from "./assets/tabler/server-2.svg";
import overview from "./assets/lucide/house.svg";
import sites from "./assets/lucide/globe.svg";
import databases from "./assets/lucide/database.svg";
import files from "./assets/lucide/folder-closed.svg";
import security from "./assets/lucide/shield-check.svg";
import runtimes from "./assets/lucide/layout-grid.svg";
import schedules from "./assets/lucide/calendar-days.svg";
import monitor from "./assets/tabler/graph.svg";
import terminal from "./assets/lucide/square-terminal.svg";
import settings from "./assets/lucide/settings.svg";
import audit from "./assets/remix/file-list-3-line.svg";
import tools from "./assets/lucide/wrench.svg";
import theme from "./assets/lucide/shirt.svg";
import navigation from "./assets/lucide/list.svg";
import firewall from "./assets/remix/shield-cross-fill.svg";
import risk from "./assets/remix/error-warning-fill.svg";
import certificate from "./assets/remix/lock-2-fill.svg";
import attack from "./assets/remix/shield-flash-fill.svg";

const props = defineProps<{ name: string }>();
const sources: Record<string, string> = {
  docker, brand, overview, sites, databases, files, security, runtimes, schedules,
  monitor, terminal, "panel-access": settings, audit, "system-tools": tools,
  theme, navigation, "nginx-waf": attack, "firewall-status": firewall, risk, certificate, attack,
};
const source = computed(() => sources[props.name]);
</script>

<template>
  <span v-if="source" class="panel-icon" :class="{ 'panel-brand-icon': name === 'brand', 'panel-chart-icon': name === 'monitor' }" :style="{ maskImage: `url(${JSON.stringify(source)})` }" aria-hidden="true" />
</template>

<style scoped>
.panel-icon {
  display: inline-block;
  width: 24px;
  height: 24px;
  flex: none;
  background: currentColor;
  mask-position: center;
  mask-size: contain;
  mask-repeat: no-repeat;
  vertical-align: middle;
}
.panel-brand-icon { transform: scaleX(-1); }
.panel-chart-icon { mask-size: 26px 26px; }
</style>
