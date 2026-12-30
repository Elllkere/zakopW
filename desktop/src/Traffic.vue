<script setup lang="ts">
import { language, t } from './i18n'
import { ref, computed, watch } from 'vue'
import { ArrowDown, ArrowUp, Info } from 'lucide-vue-next'
import Choice from './Choice.vue'
import { api, type Rate } from './api'
const props = defineProps<{ connected: boolean }>()
const emit = defineEmits<{ sample: [rate: Rate | null] }>()
const span = ref(60),
  data = ref<Rate[]>([]),
  failed = ref(false)
const series = computed(
  () =>
    [
      { key: 'Down', name: t.value.download, icon: ArrowDown, color: 'var(--blue)' },
      { key: 'Up', name: t.value.upload, icon: ArrowUp, color: 'var(--green)' },
    ] as const,
)
const values = computed(() => data.value.slice(-span.value - 1))
const peak = computed(() => Math.max(1024, ...values.value.flatMap((p) => [p.Down, p.Up])) * 1.12)
function curve(k: 'Down' | 'Up') {
  const v = values.value
  const x = (i: number) => 600 - ((v.length - 1 - i) * 600) / span.value
  const y = (i: number) => 99 - (v[i][k] / peak.value) * 95
  if (!v.length) return ''
  let path = 'M' + x(0) + ' ' + y(0)
  // Limit tangents at each peak so interpolation never overshoots a sample.
  const slope = (i: number) => {
    if (i === 0 || i === v.length - 1) return 0
    const a = y(i) - y(i - 1),
      b = y(i + 1) - y(i)
    return a * b > 0 ? (2 * a * b) / (a + b) : 0
  }
  for (let i = 1; i < v.length; i++) {
    const dx = (x(i) - x(i - 1)) / 3
    path +=
      ' C' +
      (x(i - 1) + dx) +
      ' ' +
      (y(i - 1) + slope(i - 1) / 3) +
      ' ' +
      (x(i) - dx) +
      ' ' +
      (y(i) - slope(i) / 3) +
      ' ' +
      x(i) +
      ' ' +
      y(i)
  }
  return path
}
function speed(k: 'Down' | 'Up') {
  if (!props.connected) return ['0', t.value.kb]
  const n = values.value.at(-1)?.[k]
  if (n == null || failed.value) return ['—', t.value.kb]
  const exp = n < 1048576 ? 1 : n < 1073741824 ? 2 : 3
  return [
    (n / 1024 ** exp).toLocaleString(language.value, { maximumFractionDigits: 2 }),
    ['', t.value.kb, t.value.mb, t.value.gb][exp],
  ]
}
watch(
  () => props.connected,
  (connected, _, cleanup) => {
    data.value = []
    failed.value = false
    if (!api || !connected) return
    const client = api
    let alive = true,
      reading = false
    async function sample() {
      if (reading || !alive) return
      reading = true
      try {
        const p = await client.Traffic()
        if (!alive) return
        emit('sample', p.Generation ? p : null)
        if (failed.value || p.Generation !== data.value.at(-1)?.Generation) data.value = []
        failed.value = false
        if (!p.Generation) return
        data.value.push(p)
        if (data.value.length > 301) data.value.shift()
      } catch {
        if (alive) {
          emit('sample', null)
          data.value = []
          failed.value = true
        }
      } finally {
        reading = false
      }
    }
    const timer = window.setInterval(sample, 1000)
    cleanup(() => {
      alive = false
      clearInterval(timer)
    })
    sample()
  },
  { immediate: true },
)
</script>
<template>
  <section class="panel traffic">
    <div class="row">
      <h3>{{ t.activity }}</h3>
      <span class="help" tabindex="0" :data-tip="t.activityHint"><Info :size="15" /></span>
      <Choice
        class="period push"
        :label="t.interval"
        :model-value="span"
        @update:model-value="span = Number($event)"
        :options="[
          { value: 60, label: t.oneMinute },
          { value: 300, label: t.fiveMinutes },
        ]"
      />
    </div>
    <div class="rates">
      <div v-for="s in series" :key="s.key" class="row">
        <span class="tile" :class="s.key"><component :is="s.icon" :size="19" /></span>
        <div>
          <small>{{ s.name }}</small
          ><strong
            >{{ speed(s.key)[0] }} <small>{{ speed(s.key)[1] }}</small></strong
          >
        </div>
      </div>
    </div>
    <div class="chart">
      <svg viewBox="0 0 600 100" preserveAspectRatio="none" :aria-label="t.speed">
        <path
          v-for="n in 4"
          :key="n"
          :d="'M0 ' + (n * 32 - 29) + 'H600'"
          stroke="var(--line)"
          stroke-dasharray="4 5"
          vector-effect="non-scaling-stroke"
        />
        <g v-for="s in series" :key="s.key" :style="{ color: s.color }">
          <defs>
            <linearGradient :id="s.key" x2="0" y2="1">
              <stop stop-color="currentColor" stop-opacity=".24" />
              <stop offset="1" stop-color="currentColor" stop-opacity=".02" />
            </linearGradient>
          </defs>
          <path
            v-if="values.length"
            :d="curve(s.key) + ' V100 H' + (600 - ((values.length - 1) * 600) / span) + 'Z'"
            :fill="'url(#' + s.key + ')'"
          />
          <path
            :d="curve(s.key)"
            fill="none"
            stroke="currentColor"
            stroke-width="2.35"
            vector-effect="non-scaling-stroke"
          />
        </g>
      </svg>
      <small v-if="!connected">{{ t.noActive }}</small
      ><small v-else-if="failed || !api">{{ t.noStats }}</small>
    </div>
    <div class="axis">
      <span v-for="n in [4, 3, 2, 1]" :key="n">−{{ (span * n) / 4 }} {{ t.second }}</span
      ><span>{{ t.now }}</span>
    </div>
  </section>
</template>
