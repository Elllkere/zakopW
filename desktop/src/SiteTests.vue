<script setup lang="ts">
import { vSmoothDialog } from './smoothDialog'
import { computed, ref, watch, nextTick } from 'vue'
import {
  CheckCircle2,
  CircleDashed,
  CircleAlert,
  LoaderCircle,
  RefreshCw,
  Globe2,
  Play,
  Pencil,
  Plus,
  Trash2,
  X,
  Sparkles,
  AudioLines,
  Cloud,
  Code2,
} from 'lucide-vue-next'
import { api, type SiteResult } from './api'
import { exitCountry } from './countries'
import { language, t } from './i18n'

import discord from './brands/discord.svg'
import chatgpt from './brands/openai.svg'
import claude from './brands/claude.svg'
import netflix from './brands/netflix.svg'
import { defaults, readSites, siteKey, validIcon, publicURL, type Website } from './sites'
const props = defineProps<{ session: string }>()
const emit = defineEmits<{ tested: [position: number, result: SiteResult] }>()
const symbols: Record<string, { color: string; icon?: typeof Play; logo?: string }> = {
  youtube: { icon: Play, color: '#ee515b' },
  discord: { logo: discord, color: '#7982ef' },
  chatgpt: { logo: chatgpt, color: '#27b896' },
  claude: { logo: claude, color: '#e5835f' },
  gemini: { icon: Sparkles, color: '#6e9bfb' },
  netflix: { logo: netflix, color: '#e50914' },
  spotify: { icon: AudioLines, color: '#2bb976' },
  github: { icon: Code2, color: '#9881d9' },
  cloudflare: { icon: Cloud, color: '#f2a13f' },
}
const symbol = (id: string) => symbols[id] ?? { icon: Globe2, color: 'var(--blue)' }
const sites = ref<Website[]>(readSites())
const editor = ref<HTMLDialogElement>(),
  draft = ref<Website>(),
  error = ref(''),
  confirming = ref(false),
  reading = ref(false)
const codeOpen = ref(false)
const code = ref('')
const codeInvalid = computed(() => !!code.value.trim() && !validIcon(code.value.trim()))
function setCode(value: string) {
  code.value = value
  error.value = ''
  if (draft.value && !codeInvalid.value) draft.value.svg = value.trim() || undefined
}
const image = (svg: string) => 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg)
async function edit(site?: Website) {
  draft.value = site
    ? { id: site.id, name: site.name, url: site.url, svg: site.svg }
    : { id: '', name: '', url: '' }
  error.value = ''
  confirming.value = false
  codeOpen.value = false
  code.value = site?.svg ?? ''
  await nextTick()
  editor.value?.showModal()
}
async function upload() {
  const row = draft.value
  if (!api || !row || reading.value) return
  reading.value = true
  try {
    const raw = await api.ChooseSiteIcon()
    if (!raw || draft.value !== row) return
    if (!validIcon(raw)) throw Error()
    setCode(raw)
  } catch {
    if (draft.value === row) error.value = t.value.invalidIcon
  } finally {
    reading.value = false
  }
}
function startDelete() {
  confirming.value = true
  error.value = ''
}
function save() {
  const row = draft.value
  if (!row || reading.value || (!confirming.value && codeInvalid.value)) return
  const url = publicURL(row.url.trim()),
    name = row.name.trim()
  if (!confirming.value && (!url || !name)) {
    error.value = t.value.invalidSite
    return
  }
  const updated = { id: row.id || 'site-' + crypto.randomUUID(), url, name, svg: row.svg }
  const next = confirming.value
    ? sites.value.filter((s) => s.id !== row.id)
    : row.id
      ? sites.value.map((s) => (s.id === row.id ? updated : s))
      : [...sites.value, updated]
  try {
    localStorage.setItem(siteKey, JSON.stringify(next))
  } catch {
    error.value = t.value.siteStorage
    return
  }
  const old = sites.value.find((s) => s.id === row.id)
  if (confirming.value || old?.url !== url) delete results.value[row.id]
  sites.value = next
  editor.value?.close()
}
const results = ref<Record<string, SiteResult & { date: Date }>>({})
const running = ref<string[]>([])
const batch = ref(false)
const statuses = computed(() => ({
  ok: t.value.testSuccess,
  failed: t.value.testFailed,
  dns: t.value.testDNS,
  timeout: t.value.testTimeout,
  restricted: t.value.testRestricted,
  limited: t.value.testLimit,
  redirect: t.value.testRedirect,
}))
let revision = 0
watch(
  () => props.session,
  () => {
    revision++
    results.value = {}
  },
)
async function test(id: string) {
  if (!api || running.value.includes(id) || running.value.length >= 3) return
  const token = revision
  const site = sites.value.find((s) => s.id === id)
  if (!site) return
  running.value.push(id)
  let result: SiteResult
  try {
    const predefined = defaults.find((s) => s.url === site.url)
    result = predefined ? await api.CheckSite(predefined.id) : await api.CheckWebsite(site.url)
  } catch {
    result = { State: 'failed', Path: '', Country: '', Status: 0, Millis: 0 }
  } finally {
    running.value = running.value.filter((k) => k !== id)
  }
  const position = sites.value.indexOf(site)
  if (token !== revision || position < 0) return
  results.value[id] = { ...result, date: new Date() }
  emit('tested', position + 1, result)
}
async function testAll() {
  if (batch.value || running.value.length) return
  batch.value = true
  const token = revision
  const queue = sites.value.slice()
  async function work() {
    while (token === revision && queue.length) await test(queue.shift()!.id)
  }
  try {
    await Promise.all([work(), work(), work()])
  } finally {
    batch.value = false
  }
}
const cards = computed(() =>
  sites.value.map((s) => {
    const result = results.value[s.id]
    const busy = running.value.includes(s.id)
    const region = exitCountry(result?.Country)
    return {
      ...s,
      ...symbol(s.id),
      busy,
      result,
      region,
      text: busy ? t.value.testBusy : result ? statuses.value[result.State] : t.value.testWait,
    }
  }),
)
</script>
<template>
  <section class="view site-tests">
    <div class="row sites-head">
      <div>
        <h3>{{ t.siteTitle }}</h3>
        <small>{{ t.sitesHint }}</small>
      </div>
      <button class="secondary push" data-site-add :disabled="batch" @click="edit()">
        <Plus :size="16" />{{ t.addSite }}
      </button>
      <button
        class="primary"
        data-sites
        :disabled="!sites.length || batch || !!running.length"
        @click="testAll"
      >
        <RefreshCw :size="16" :class="{ spin: batch }" />{{ t.testAll }}
      </button>
    </div>
    <div class="scroll sites-grid">
      <small v-if="!sites.length" class="empty">{{ t.noSites }}</small>
      <article v-for="s of cards" :key="s.id" class="panel site" :data-site="s.id" :aria-busy="s.busy">
        <div class="row">
          <span class="site-symbol" :style="{ '--accent': s.color }">
            <img v-if="s.svg" :src="image(s.svg)" alt="" />
            <i v-else-if="s.logo" :style="{ maskImage: 'url(' + JSON.stringify(s.logo) + ')' }"></i>
            <component v-else :is="s.icon" :size="19"
          /></span>
          <b class="cut" :data-tip="s.url">{{ s.name }}</b>
          <button
            class="icon push"
            data-site-edit
            :aria-label="t.editSite + ' ' + s.name"
            :data-tip="t.editSite"
            :disabled="batch || s.busy"
            @click="edit(s)"
          >
            <Pencil :size="15" />
          </button>
          <button
            class="icon"
            data-run
            :data-tip="t.testOne"
            :aria-label="t.testOne + ' ' + s.name"
            :disabled="batch || s.busy || running.length >= 3"
            @click="test(s.id)"
          >
            <RefreshCw :size="16" :class="{ spin: s.busy }" />
          </button>
        </div>
        <div class="row site-status" aria-live="polite">
          <span
            :data-result="s.busy ? 'busy' : s.result?.State || 'idle'"
            :data-tip="!s.busy && s.result?.Status ? 'HTTP ' + s.result.Status : undefined"
          >
            <LoaderCircle v-if="s.busy" :size="15" class="spin" />
            <CircleDashed v-else-if="!s.result" :size="15" />
            <CheckCircle2 v-else-if="s.result.State === 'ok'" :size="15" />
            <CircleAlert v-else :size="15" />{{ s.text }}</span
          >
          <span
            v-if="!s.busy && s.result"
            class="site-country"
            :data-tip="s.region?.[language] ?? t.unknownSiteCountry"
          >
            <img v-if="s.region" :src="s.region.flag" alt="" /><Globe2 v-else :size="14" />{{
              s.region?.code ?? '—'
            }}
          </span>
        </div>
        <div class="row site-details">
          <small :data-tip="s.result?.Path ? t.testRoute : undefined">{{
            s.result?.Path === 'tun' ? t.testTunnel : s.result?.Path === 'outside' ? t.testOutside : '—'
          }}</small>
          <small v-if="s.result?.Millis">{{ s.result.Millis }} {{ t.ms }}</small>
          <small class="push" :data-tip="s.result?.date.toLocaleString(language)">{{
            s.result?.date.toLocaleTimeString(language, { hour12: false }) ?? '—'
          }}</small>
        </div>
      </article>
    </div>
    <small>{{ t.sitesCountry }}</small>
    <dialog
      v-if="draft"
      ref="editor"
      data-site-editor
      @cancel.prevent="!reading && editor?.close()"
      @close="draft = undefined"
    >
      <form v-smooth-dialog @submit.prevent="save">
        <div class="row">
          <h3>{{ draft.id ? t.editSite : t.addSite }}</h3>
          <button class="icon push" type="button" :aria-label="t.close" @click="editor?.close()">
            <X :size="18" />
          </button>
        </div>
        <p v-if="confirming">
          {{ t.deleteSite.replace('{name}', () => sites.find((s) => s.id === draft?.id)?.name ?? '') }}
        </p>
        <template v-else>
          <label
            >{{ t.siteName
            }}<input
              autofocus
              required
              maxlength="64"
              v-model="draft.name"
              data-site-name
              placeholder="Example"
          /></label>
          <label
            >{{ t.siteURL
            }}<input
              required
              type="url"
              maxlength="2048"
              v-model="draft.url"
              data-site-url
              placeholder="https://example.org/"
              autocomplete="off"
          /></label>
          <small>{{ t.siteURLHint }}</small>
          <div class="row">
            <span class="site-symbol" :style="{ '--accent': symbol(draft.id).color }">
              <img v-if="draft.svg" :src="image(draft.svg)" alt="" />
              <i
                v-else-if="symbol(draft.id).logo"
                :style="{ maskImage: 'url(' + JSON.stringify(symbol(draft.id).logo) + ')' }"
              ></i>
              <component v-else :is="symbol(draft.id).icon" :size="19" />
            </span>

            <button class="secondary" type="button" :disabled="reading" data-svg-file @click="upload">
              {{ t.siteIcon }}
            </button>
            <button
              type="button"
              class="secondary"
              :aria-pressed="codeOpen"
              data-svg-toggle
              @click="codeOpen = !codeOpen"
            >
              {{ t.svgCode }}
            </button>
            <button
              v-if="draft.svg || code"
              class="icon"
              type="button"
              :aria-label="t.resetIcon"
              :data-tip="t.resetIcon"
              @click="setCode('')"
            >
              <X :size="16" />
            </button>
          </div>
          <textarea
            v-if="codeOpen"
            class="svg-code"
            data-svg-code
            :aria-label="t.svgCode"
            placeholder='&lt;svg xmlns="http://www.w3.org/2000/svg" …&gt;…&lt;/svg&gt;'
            rows="4"
            spellcheck="false"
            :value="code"
            @input="setCode(($event.target as HTMLTextAreaElement).value)"
          ></textarea>
        </template>
        <small v-if="!confirming && (error || codeInvalid)" class="bad" role="alert">{{
          error || t.invalidIcon
        }}</small>
        <div class="row">
          <button
            v-if="draft.id && !confirming"
            type="button"
            data-delete-test
            class="icon bad"
            :aria-label="t.remove"
            :data-tip="t.remove"
            @click="startDelete"
          >
            <Trash2 :size="18" />
          </button>
          <button
            type="button"
            class="secondary push"
            @click="confirming ? (confirming = false) : editor?.close()"
          >
            {{ t.cancel }}
          </button>
          <button class="primary" :disabled="reading || (!confirming && codeInvalid)">
            {{ confirming ? t.remove : draft.id ? t.save : t.add }}
          </button>
        </div>
      </form>
    </dialog>
  </section>
</template>
<style scoped>
.svg-code {
  font-family: Consolas, monospace;
  font-size: 13px;
  overflow-wrap: anywhere;
}
[data-svg-toggle][aria-pressed='true'] {
  color: var(--blue);
  background: var(--soft);
}
.sites-head > div {
  max-width: 620px;
}
.sites-head small {
  display: block;
  margin-top: 4px;
}
.sites-head button {
  flex-shrink: 0;
}
.sites-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(224px, 100%), 1fr));
  gap: 14px;
  align-content: start;
  padding: 1px 3px 6px 1px;
}
.site {
  padding: 16px;
  display: grid;
  gap: 15px;
  transition: border-color 0.2s;
}
.site:hover {
  border-color: color-mix(in srgb, var(--blue) 35%, var(--line));
}
.site-symbol {
  display: grid;
  place-items: center;
  width: 34px;
  height: 34px;
  border-radius: 11px;
  color: var(--accent);
  background: color-mix(in srgb, var(--accent) 13%, transparent);
}
.site > .row:first-child {
  gap: 6px;
  min-width: 0;
}
.site {
  grid-template-columns: minmax(0, 1fr);
}
.site-symbol,
.site .icon {
  flex-shrink: 0;
}
.site-symbol img,
.site-symbol i {
  width: 21px;
  height: 21px;
  object-fit: contain;
}
.site-symbol i {
  background: currentColor;
  mask: center/contain no-repeat;
}
.site > .row:first-child .icon {
  width: 27px;
  height: 29px;
  padding: 0;
  justify-content: center;
}
.site b {
  margin-left: 3px;
  font-size: 15px;
}
.site-status {
  gap: 6px;
  flex-wrap: wrap;
}
.site-status span {
  display: inline-flex;
  gap: 5px;
  align-items: center;
  font-size: 12px;
  font-weight: 720;
  border-radius: 9px;
  padding: 4px 8px;
  color: var(--sub);
  background: var(--hover);
}
.site-status [data-result='ok'] {
  color: #11836c;
  background: var(--mint);
}
.dark .site-status [data-result='ok'] {
  color: var(--green);
}
.site-status [data-result='busy'] {
  color: var(--blue);
  background: var(--soft);
}
.site-status [data-result='failed'],
.site-status [data-result='timeout'],
.site-status [data-result='dns'],
.site-status [data-result='restricted'] {
  color: #d24458;
  background: #fa526417;
}
.dark
  .site-status
  :is([data-result='failed'], [data-result='timeout'], [data-result='dns'], [data-result='restricted']) {
  color: #ff8493;
}
.site-country img {
  width: 17px;
  border-radius: 3px;
}
.site-details {
  border-top: 1px solid var(--line);
  padding-top: 10px;
  gap: 8px;
}
.site-details small {
  font-size: 11.5px;
}
@media (min-width: 1050px) {
  .sites-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}
@media (max-height: 710px) {
  .site {
    padding: 12px 14px;
    gap: 10px;
  }
  .sites-grid {
    gap: 10px;
  }
}
</style>
