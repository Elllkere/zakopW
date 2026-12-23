<script setup lang="ts">
import { ref, watch } from 'vue'
import { Eye, EyeOff } from 'lucide-vue-next'
import { api } from './api'
import { t } from './i18n'
defineOptions({ inheritAttrs: false })
const props = defineProps<{
  id: string
  member?: number
  field: string
  saved?: boolean
  modelValue: string
}>()
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()
const shown = ref(false)
const stored = ref('')
const error = ref(false)
let epoch = 0
function hide() {
  epoch++
  shown.value = false
  stored.value = ''
  error.value = false
}
watch(() => [props.id, props.member, props.saved, props.field], hide)
async function toggle() {
  if (shown.value) return hide()
  const ticket = ++epoch
  error.value = false
  if (props.saved && !props.modelValue) {
    try {
      const value =
        props.field === 'SubscriptionURL'
          ? await api!.RevealSubscriptionURL(props.id)
          : await api!.RevealConnection(props.id, props.member ?? 0, props.field)
      if (ticket !== epoch) return
      stored.value = value
    } catch {
      if (ticket === epoch) error.value = true
      return
    }
  }
  shown.value = true
}
function change(event: Event) {
  epoch++
  stored.value = ''
  emit('update:modelValue', (event.target as HTMLInputElement).value)
}
</script>
<template>
  <span class="secret-field">
    <input
      v-bind="$attrs"
      :type="shown ? 'text' : 'password'"
      :value="modelValue || stored"
      :placeholder="saved ? '••••••••' : ''"
      autocomplete="new-password"
      spellcheck="false"
      @input="change"
    />
    <button
      type="button"
      class="icon"
      :data-reveal="field"
      :aria-label="shown ? t.hideSecret : t.showSecret"
      :aria-pressed="shown"
      @click="toggle"
    >
      <EyeOff v-if="shown" :size="16" /><Eye v-else :size="16" />
    </button>
  </span>
  <small v-if="error" role="alert">{{ t.revealFailed }}</small>
</template>
<style scoped>
.secret-field {
  display: block;
  position: relative;
}
.secret-field input {
  padding-right: 40px;
  height: 40px;
  font-size: 13px;
  width: 100%;
}
.secret-field button {
  position: absolute;
  right: 3px;
  bottom: 2px;
  height: 36px;
  width: 36px;
}
</style>
