import { computed, ref, watch } from 'vue'

export const motionModes = ['system', 'on', 'off'] as const
type MotionMode = (typeof motionModes)[number]

const saved = localStorage.getItem('animations')
export const motionMode = ref<MotionMode>(saved === 'on' || saved === 'off' ? saved : 'system')
const media = matchMedia('(prefers-reduced-motion: reduce)')
const systemReduced = ref(media.matches)
media.addEventListener('change', (event) => {
  systemReduced.value = event.matches
})

export const reducedMotion = computed(
  () => motionMode.value === 'off' || (motionMode.value === 'system' && systemReduced.value),
)
watch(reducedMotion, (reduce) => document.documentElement.classList.toggle('reduce-motion', reduce), {
  immediate: true,
})
watch(motionMode, (mode) => localStorage.setItem('animations', mode))
