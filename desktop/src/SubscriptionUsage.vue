<script setup lang="ts">
import { computed, ref, onUnmounted } from 'vue'
import { t, language } from './i18n'
import type { Entry } from './api'

const props = defineProps<{ plan: Entry['Schedule'] }>()
const usage = computed(() => props.plan.Usage)
const now = ref(Date.now())
const timer = window.setInterval(() => (now.value = Date.now()), 30000)
onUnmounted(() => clearInterval(timer))
const expired = computed(() => !!usage.value?.Expires && usage.value.Expires * 1000 <= now.value)
function date(seconds: number) {
  return new Date(seconds * 1000).toLocaleString(language.value === 'ru' ? 'ru-RU' : 'en-GB', {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
}
function bytes(n: number) {
  const units =
    language.value === 'ru'
      ? ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ', 'ПиБ', 'ЭиБ']
      : ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB']
  let i = 0
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  return n.toLocaleString(language.value, { maximumFractionDigits: 2 }) + ' ' + units[i]
}
const summary = computed(() => {
  const u = usage.value
  if (!u) return ''
  const parts: string[] = []
  if (u.HasTotal && u.Total && u.HasUsed)
    parts.push(t.value.remaining + ' ' + bytes(Math.max(0, u.Total - u.Used)) + ' / ' + bytes(u.Total))
  else {
    if (u.HasTotal) parts.push(u.Total ? t.value.usageLimit + ' ' + bytes(u.Total) : t.value.unlimited)
    if (u.HasUsed) parts.push(t.value.usageSpent + ' ' + bytes(u.Used))
  }
  if (u.HasExpiry)
    parts.push(
      u.Expires
        ? (expired.value ? t.value.expired : t.value.until) + ' ' + date(u.Expires)
        : t.value.noExpiry,
    )
  return parts.join(' · ')
})
</script>
<template>
  <small data-updated>{{ t.lastUpdated }} {{ plan.Updated ? date(plan.Updated) : '—' }}</small>
  <div
    v-if="summary && usage"
    class="usage"
    :data-tip="plan.Updated ? t.usageAsOf + ' ' + date(plan.Updated) : undefined"
  >
    <small :class="{ over: expired }">{{ summary }}</small>
    <progress
      v-if="usage.HasUsed && usage.HasTotal && usage.Total > 0"
      :aria-label="t.usageSpent"
      :max="usage.Total"
      :value="Math.min(usage.Used, usage.Total)"
      :class="{ over: usage.Used >= usage.Total }"
    />
  </div>
</template>
<style scoped>
.usage small {
  white-space: normal;
  overflow-wrap: normal;
}
progress {
  display: block;
  appearance: none;
  width: 100%;
  height: 5px;
  border: none;
  margin-top: 8px;
  color: var(--blue);
}
progress::-webkit-progress-bar {
  background: var(--line);
  border-radius: 8px;
}
progress::-webkit-progress-value {
  background: currentColor;
  border-radius: 8px;
}
.over {
  color: #dc7055;
}
</style>
