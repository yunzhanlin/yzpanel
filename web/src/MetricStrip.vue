<script setup lang="ts">
import { computed } from "vue";
const props = defineProps<{ title: string; values: number[]; unit: string }>();
const max = computed(() => Math.max(1, ...props.values));
const points = computed(() =>
  props.values
    .map(
      (v, i) =>
        (i * 600) / Math.max(1, props.values.length - 1) +
        "," +
        (74 - (v * 68) / max.value),
    )
    .join(" "),
);
</script>
<template>
  <figure v-if="values.length">
    <figcaption>
      {{ title }}　<strong
        >{{ values[values.length - 1].toFixed(2) }} {{ unit }}</strong
      ><small
        >最近 {{ values.length }} 次 · 峰值
        {{ Math.max(...values).toFixed(2) }}</small
      >
    </figcaption>
    <svg
      role="img"
      :aria-label="title + '变化趋势'"
      viewBox="0 0 600 80"
      preserveAspectRatio="none"
    >
      <path d="M0 6H600 M0 40H600 M0 74H600" stroke="var(--line)" />
      <polygon
        :points="'0,74 ' + points + ' 600,74'"
        fill="currentColor"
        opacity=".08"
        v-if="values.length > 1"
      />
      <polyline
        :points="points"
        fill="none"
        stroke="currentColor"
        stroke-width="2"
        vector-effect="non-scaling-stroke"
      />
      <circle
        v-if="values.length === 1"
        cx="3"
        :cy="74 - (values[0] * 68) / max"
        r="3"
        fill="currentColor"
      />
    </svg>
  </figure>
</template>
<style scoped>
figure {
  margin: 14px 0;
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 12px;
}
figcaption {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  font-size: 13px;
}
small {
  margin-left: auto;
  color: var(--mute);
}
svg {
  display: block;
  width: 100%;
  height: 84px;
  color: var(--accent);
  margin-top: 12px;
}
</style>
