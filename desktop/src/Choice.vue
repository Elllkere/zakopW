<script setup lang="ts">
import { ref, onMounted, onUnmounted, nextTick, computed, type Component } from 'vue'
import { Check, ChevronDown } from 'lucide-vue-next'
type Option = { value: string | number; label: string; icon?: Component; flag?: string }
const props = defineProps<{
  disabled?: boolean
  label: string
  options: readonly Option[]
  modelValue: string | number
}>()
const emit = defineEmits<{ 'update:modelValue': [value: string | number] }>()
const root = ref<HTMLElement>(),
  trigger = ref<HTMLButtonElement>(),
  open = ref(false)
const current = computed(() => props.options.find((o) => o.value === props.modelValue)!)
function away(e: Event) {
  if (!root.value?.contains(e.target as Node)) open.value = false
}
onMounted(() => document.addEventListener('pointerdown', away))
onUnmounted(() => document.removeEventListener('pointerdown', away))
async function show(direction = 0) {
  open.value = true
  await nextTick()
  const index = props.options.indexOf(current.value)
  const items = root.value!.querySelectorAll<HTMLButtonElement>('button[role=option]')
  items[(index + direction + items.length) % items.length]?.focus()
}
function close() {
  open.value = false
  trigger.value?.focus()
}
function move(e: KeyboardEvent, d: number) {
  e.preventDefault()
  if (!open.value) {
    show()
    return
  }
  const items = Array.from(root.value!.querySelectorAll<HTMLButtonElement>('[role=option]'))
  items[(items.indexOf(e.target as HTMLButtonElement) + d + items.length) % items.length]?.focus()
}
function selectOption(o: Option) {
  emit('update:modelValue', o.value)
  close()
}
</script>
<template>
  <div
    class="choice"
    ref="root"
    @focusout="
      (e) => {
        if (e.relatedTarget && !root?.contains(e.relatedTarget as Node)) open = false
      }
    "
    @keydown.down="move($event, 1)"
    @keydown.up="move($event, -1)"
    @keydown.esc="
      (e) => {
        if (open) {
          e.stopPropagation()
          e.preventDefault()
          close()
        }
      }
    "
  >
    <button
      type="button"
      class="trigger"
      ref="trigger"
      :disabled="disabled"
      :aria-label="label"
      aria-haspopup="listbox"
      :aria-expanded="open"
      @click="open ? close() : show()"
    >
      <img v-if="current.flag" class="country-flag" alt="" :src="current.flag" />
      <component v-else-if="current.icon" :is="current.icon" :class="current.value" :size="17" />
      <span>{{ current.label }}</span><ChevronDown :size="15" class="push" />
    </button>
    <Transition name="pop"
      ><div v-if="open" role="listbox" :aria-label="label">
        <button
          type="button"
          role="option"
          :data-value="o.value"
          v-for="o in options"
          :key="o.value"
          :aria-selected="o === current"
          @click="selectOption(o)"
        >
          <img v-if="o.flag" class="country-flag" alt="" :src="o.flag" />
          <component v-else-if="o.icon" :is="o.icon" :class="o.value" :size="17" />
          <span>{{ o.label }}</span><Check v-if="o === current" :size="15" class="push" />
        </button></div
    ></Transition>
  </div>
</template>
