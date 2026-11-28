<script setup lang="ts">
import { releaseUpdateRequired } from "./releaseUpdate";
function refreshPage() { window.location.reload(); }
function dismissNotice() { releaseUpdateRequired.value = false; }
</script>

<template>
  <aside v-if="releaseUpdateRequired" class="release-update-notice" role="alert" aria-live="assertive">
    <div>
      <strong>页面组件暂时无法加载</strong>
      <p>面板可能已更新或网络已断开。请先保留未保存内容，再刷新页面继续操作。</p>
    </div>
    <div class="release-update-actions">
      <button type="button" class="defer-refresh" @click="dismissNotice">稍后处理</button>
      <button type="button" @click="refreshPage">刷新页面</button>
    </div>
  </aside>
</template>

<style scoped>
.release-update-notice { position: fixed; z-index: 5000; top: 14px; left: 50%; transform: translateX(-50%); width: min(640px, calc(100% - 28px)); box-sizing: border-box; display: flex; align-items: center; gap: 18px; padding: 16px 20px; border: 1px solid #efd6a5; border-radius: 8px; color: #634b22; background: #fff9ed; box-shadow: 0 6px 22px #12233321; }
.release-update-notice p { margin: 6px 0 0; font-size: 13px; line-height: 1.65; }
.release-update-notice button { flex: none; border: 1px solid #00ad50; border-radius: 5px; background: #00ad50; color: #fff; font: inherit; font-size: 13px; padding: 8px 12px; cursor: pointer; }
.release-update-actions { display: flex; flex: none; gap: 8px; }
.release-update-notice .defer-refresh { border-color: #d9c69f; background: transparent; color: #634b22; }
@media (max-width: 600px) { .release-update-notice { flex-direction: column; align-items: flex-start; gap: 12px; padding: 14px; } .release-update-actions { align-self: flex-end; } }
</style>
