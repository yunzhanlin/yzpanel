<script setup lang="ts">
import { computed, ref, watch, nextTick } from "vue";
import { FullScreen, ScaleToOriginal } from "@element-plus/icons-vue";
import SoftwareLogo from "./SoftwareLogo.vue";
import "./serviceWindow.css";
const props = defineProps<{
  family: string;
  name: string;
  version?: string;
  status?: string;
  healthy?: boolean;
  tab: string;
  items: readonly (readonly [string, string, string?])[];
  locked?: boolean;
}>();
const emit = defineEmits<{ select: [id: string] }>();
const expanded = ref(false);
const panel = ref<HTMLElement>();
const title = computed(() => props.items.find((x) => x[0] === props.tab)?.[1]);
watch(
  () => props.tab,
  async () => {
    await nextTick();
    if (panel.value) {
      panel.value.scrollTop = 0;
      panel.value
        .closest(".service-window")
        ?.querySelector(".svc-nav [aria-current]")
        ?.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  },
);
function navigate(event: KeyboardEvent) {
  if (props.locked || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const menu = event.currentTarget as HTMLElement;
  const buttons = Array.from(menu.querySelectorAll<HTMLButtonElement>("button[data-page]"));
  const index = buttons.indexOf(event.target as HTMLButtonElement);
  if (index < 0) return;
  const horizontal = getComputedStyle(menu).display === "flex";
  const next = event.key === "Home" ? 0 : event.key === "End" ? buttons.length - 1 :
    event.key === (horizontal ? "ArrowRight" : "ArrowDown") ? index + 1 :
    event.key === (horizontal ? "ArrowLeft" : "ArrowUp") ? index - 1 : undefined;
  if (next === undefined) return;
  event.preventDefault();
  buttons[(next + buttons.length) % buttons.length].focus();
}
function select(id: string) {
  if (!props.locked && id !== props.tab) emit("select", id);
}
</script>
<template>
  <div class="service-window" :class="{ expanded }" :data-service="family">
    <header class="svc-head">
      <SoftwareLogo :family="family" />
      <strong>{{ name }} 管理</strong
      ><span v-if="version" class="svc-ver" :title="version">{{ version }}</span>
      <span v-if="status" class="svc-state" :class="{ ok: healthy }">{{
        status
      }}</span>
      <button
        class="svc-resize"
        type="button"
        :aria-label="expanded ? '还原窗口' : '放大窗口'"
        @click="expanded = !expanded"
      >
        <el-icon
          ><ScaleToOriginal v-if="expanded" /><FullScreen v-else
        /></el-icon>
      </button>
    </header>
    <nav class="svc-nav" @keydown="navigate" :aria-label="name + ' 管理菜单'">
      <template v-for="[id, label, group] in items" :key="id">
        <small v-if="group">{{ group }}</small>
        <button
          type="button"
          :data-page="id"
          :aria-current="tab === id ? 'page' : undefined"
          :disabled="locked && tab !== id"
          @click="select(id)"
        >
          {{ label }}
        </button>
      </template>
    </nav>
    <div class="svc-main">
      <div class="svc-toolbar">
        <h3>{{ title }}</h3>
        <slot name="tools" />
      </div>
      <section ref="panel" class="svc-scroll" :aria-label="title" tabindex="0">
        <slot />
      </section>
    </div>
  </div>
</template>
