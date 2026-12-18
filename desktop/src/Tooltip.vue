<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
const el = ref<HTMLElement>()
let last: HTMLElement | null = null,
  timer = 0
function hide() {
  clearTimeout(timer)
  if (el.value?.matches(':popover-open')) el.value.hidePopover()
  last = null
}
function show(e: Event) {
  const target = (e.target as HTMLElement)?.closest<HTMLElement>('[data-tip]') || null
  if (last === target) return
  hide()
  if (!target || target.matches(':disabled')) return
  last = target
  timer = window.setTimeout(() => {
    const tip = el.value
    if (!tip || !target.isConnected || !target.dataset.tip) return
    tip.textContent = target.dataset.tip
    tip.showPopover()
    const b = target.getBoundingClientRect()
    tip.style.left =
      Math.max(9, Math.min(innerWidth - tip.offsetWidth - 9, b.left + b.width / 2 - tip.offsetWidth / 2)) +
      'px'
    tip.style.top =
      (b.bottom + tip.offsetHeight + 14 > innerHeight ? b.top - tip.offsetHeight - 9 : b.bottom + 9) + 'px'
  }, 360)
}
function left(e: MouseEvent) {
  if (last && !last.contains(e.relatedTarget as Node)) hide()
}
const hideEvents = ['pointerdown', 'scroll', 'keydown', 'focusout']
onMounted(() => {
  document.addEventListener('pointerover', show)
  document.addEventListener('focusin', show)
  document.addEventListener('pointerout', left)
  for (const event of hideEvents) document.addEventListener(event, hide, true)
  window.addEventListener('blur', hide)
})
onUnmounted(() => {
  hide()
  document.removeEventListener('pointerover', show)
  document.removeEventListener('focusin', show)
  document.removeEventListener('pointerout', left)
  for (const event of hideEvents) document.removeEventListener(event, hide, true)
  window.removeEventListener('blur', hide)
})
</script>
<template><div ref="el" popover="manual" role="tooltip" class="hint"></div></template>
