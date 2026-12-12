<script setup lang="ts">
import SoftwareLogo from "./SoftwareLogo.vue";
defineProps<{
  name: string;
  family: string;
  facts: (string | number | undefined)[][];
}>();
</script>
<template>
  <div class="manager-summary">
    <div class="manager-product">
      <SoftwareLogo :family="family" /><strong>{{ name }}</strong>
    </div>
    <dl v-for="[label, value] in facts" :key="label">
      <dt>{{ label }}</dt>
      <dd>{{ value ?? "待核对" }}</dd>
    </dl>
  </div>
</template>
<style scoped>
.manager-summary {
  display: grid;
  grid-template-columns: 1.2fr repeat(3, minmax(0, 1fr));
  gap: 16px;
  padding: 18px 10px;
  border-block: 1px solid var(--panel-border);
  margin-bottom: 18px;
  align-items: center;
}
.manager-product {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 18px;
  overflow-wrap: anywhere;
}
dl,
dd {
  margin: 0;
}
dl {
  border-left: 1px solid var(--panel-border);
  padding-left: 16px;
}
dt {
  color: var(--panel-muted);
  font-size: 12px;
}
dd {
  font-weight: 600;
  font-size: 16px;
  margin-top: 5px;
  overflow-wrap: anywhere;
  color: var(--panel-text);
}
@media (max-width: 720px) {
  .manager-summary {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    padding: 12px 0;
    gap: 12px;
  }
  dl {
    padding-left: 10px;
  }
  .manager-product,
  dd {
    font-size: 14px;
  }
}
</style>
