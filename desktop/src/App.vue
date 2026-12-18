<script setup lang="ts">
import { computed, ref, onMounted, onUnmounted, nextTick } from 'vue'
import {
  LayoutGrid,
  Cable,
  Layers3,
  Split,
  ScrollText,
  Settings,
  Sun,
  Moon,
  RefreshCw,
  ListRestart,
  ArrowUp,
  ArrowDown,
  Send,
  Ban,
  Minus,
  Square,
  X,
  Power,
  ChevronRight,
  ChevronDown,
  Globe2,
  ArrowUpRight,
  AppWindow,
  Network,
  Plus,
  Trash2,
  Pencil,
  FolderOpen,
  Info,
  Check,
  Search,
  Eye,
  EyeOff,
  ShieldCheck,
  ArrowRight,
  LoaderCircle,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-vue-next'
import { api, frame, type Rules, type Rule, type Action, type State, type Entry } from './api'
import Choice from './Choice.vue'
import Tooltip from './Tooltip.vue'
import Traffic from './Traffic.vue'
const nav = [
  { name: 'Обзор', icon: LayoutGrid },
  { name: 'Подключения', icon: Cable },
  { name: 'Подписки', icon: Layers3 },
  { name: 'Правила', icon: Split },
  { name: 'Журнал', icon: ScrollText },
  { name: 'Настройки', icon: Settings },
]
const groups = [
  {
    key: 'processes',
    icon: AppWindow,
    name: 'Процессы',
    hint: 'Имя .exe отслеживает переносы. Полный путь привязывает правило к одному файлу.',
    example: 'Discord.exe\nTelegram.exe',
  },
  {
    key: 'domains',
    icon: Globe2,
    name: 'Домены',
    hint: 'Без префикса — содержит. equal: точно · domain: с поддоменами · starts: начало · ends: конец.',
    example: 'goog\nequal:example.com',
  },
  {
    key: 'prefixes',
    icon: Network,
    name: 'IP и подсети',
    hint: 'IPv4, IPv6 или подсеть в формате CIDR.',
    example: '203.0.113.0/24',
  },
] as const
const page = ref(0),
  dark = ref(localStorage.getItem('theme') === 'dark')
const state = ref<State>('offline'),
  connected = computed(() => state.value === 'connected')
const entries = ref<Entry[]>([]),
  chosen = computed(() => entries.value.find((s) => s.Selected))
const rules = ref<Rules>([])
const draft = ref<Rules>([])
const dirty = computed(() => JSON.stringify(rules.value) !== JSON.stringify(draft.value))
const query = ref(''),
  dialog = ref(''),
  busy = ref(false),
  ready = ref(false),
  problem = ref(''),
  toast = ref('')
const name = ref(''),
  input = ref(''),
  visible = ref(false),
  index = ref(-1),
  target = ref(0)
const logs = ref<{ time: string; text: string; bad: boolean }[]>([])
const list = computed(() =>
  entries.value.filter((s) =>
    [s.Host, s.Label, s.Scheme, s.Source].join(' ').toLowerCase().includes(query.value.toLowerCase()),
  ),
)
const sources = computed(() =>
  Array.from(new Set(entries.value.filter((s) => s.Subscription).map((s) => s.Source))),
)
const count = (n: string) => entries.value.filter((s) => s.Source === n).length
const box = ref<HTMLDialogElement>()
let tick: number, hide: number
function theme(d: boolean) {
  dark.value = d
  localStorage.setItem('theme', d ? 'dark' : 'light')
}
function log(text: string, bad = false) {
  logs.value.unshift({ text, bad, time: new Date().toLocaleTimeString('ru-RU') })
  logs.value.length = Math.min(200, logs.value.length)
}
function notify(text: string, bad = false) {
  log(text, bad)
  toast.value = text
  clearTimeout(hide)
  hide = window.setTimeout(() => (toast.value = ''), bad ? 6500 : 3200)
}
function close() {
  box.value?.close()
  dialog.value = ''
  problem.value = ''
  input.value = ''
  name.value = ''
  visible.value = false
}
async function open(kind: string, n = '', v = '') {
  name.value = n
  input.value = v
  problem.value = ''
  dialog.value = kind
  visible.value = false
  await nextTick()
  box.value?.showModal()
  box.value?.querySelector<HTMLElement>('input, textarea')?.focus()
}
function go(i: number) {
  if (busy.value) return
  if (page.value === 3 && dirty.value && i !== 3) {
    target.value = i
    open('discard')
    return
  }
  page.value = i

  query.value = ''
}
function reset() {
  draft.value = JSON.parse(JSON.stringify(rules.value))
}
async function load() {
  if (!api) throw 'Откройте приложение zakopW для доступа к клиенту.'
  const data = await api.Load()
  entries.value = data.Entries
  rules.value = data.Rules
  state.value = data.State
  reset()
  ready.value = true
}
async function perform(fn: () => Promise<unknown>, msg: string) {
  if (busy.value) return
  busy.value = true
  try {
    await fn()
    await load()
    close()
    notify(msg)
  } catch (e) {
    const text = typeof e === 'string' ? e : 'Операция не выполнена. Проверьте состояние клиента.'
    if (dialog.value) {
      problem.value = text
      log(text, true)
    } else notify(text, true)
    if (api) state.value = await api.Status().catch(() => 'offline' as const)
  } finally {
    busy.value = false
  }
}
function power() {
  if (connected.value) return perform(() => api!.Control('disconnect'), 'Отключено')
  if (!chosen.value) return
  if (state.value === 'offline') return open('offline')
  return perform(() => api!.Control('connect'), 'Подключено')
}
function reload() {
  if (dirty.value) return notify('Сначала сохраните или отмените изменения правил.', true)
  if (connected.value) return open('reload')
  perform(async () => {}, 'Каталог и правила перечитаны')
}
function catalog(action: string, n: string, v = '') {
  perform(() => api!.Catalog(action, n, v), 'Каталог подключений обновлён')
}
const actions = {
  proxy: { value: 'proxy', label: 'Прокси', icon: Send },
  direct: { value: 'direct', label: 'Напрямую', icon: ArrowUpRight },
  block: { value: 'block', label: 'Блокировка', icon: Ban },
} as const
const fields = ref({ processes: '', domains: '', prefixes: '' })
function needsFullDNS(value: string) {
  return value.length > 0 && !/^(?:equal:|full:|domain:|sub:|\*?\.)/i.test(value)
}
const fullDNS = computed(() => fields.value.domains.split(/[\s,;]+/).some(needsFullDNS))
const fullDraft = computed(() =>
  draft.value.some(
    (r, i) => r.domains.some(needsFullDNS) && draft.value.slice(i).some((item) => item.action !== 'direct'),
  ),
)
const action = ref<Action>('proxy')
const keys = new WeakMap<Rule, number>()
let serial = 0
function keyFor(r: Rule) {
  if (!keys.has(r)) keys.set(r, ++serial)
  return keys.get(r)!
}
function move(i: number, d: number) {
  const item = draft.value.splice(i, 1)[0]
  draft.value.splice(i + d, 0, item)
}
function edit(i = -1) {
  index.value = i
  const r = draft.value[i]
  action.value = r?.action ?? 'proxy'
  for (const { key } of groups) fields.value[key] = r?.[key].join('\n') || ''
  open('rule', r?.name ?? '')
}
async function commitRule() {
  const r: Rule = {
    name: name.value.trim(),
    action: action.value,
    processes: [],
    domains: [],
    prefixes: [],
  }
  for (const { key } of groups) {
    const unique = new Set<string>()
    const parts = fields.value[key].split(key === 'processes' ? /[\r\n;]+|(?<=\.exe),\s*/i : /[\s,;]+/)
    for (const raw of parts) {
      const text = raw.trim().replace(/^"(.+)"$/, '$1')
      const id = text.toLowerCase()
      if (!text || unique.has(id)) continue
      unique.add(id)
      r[key].push(text)
    }
  }
  if (!r.processes.length && !r.domains.length && !r.prefixes.length) {
    problem.value = 'Укажите хотя бы одно условие.'
    return
  }
  const next = [...draft.value]
  next[index.value < 0 ? next.length : index.value] = r
  busy.value = true
  try {
    await api!.Validate(next)
    draft.value = next
    close()
  } catch (e) {
    problem.value = typeof e === 'string' ? e : 'Проверьте значения полей.'
  } finally {
    busy.value = false
  }
}
function submitSave() {
  return perform(() => api!.Save(draft.value), 'Правила сохранены')
}
function submit() {
  const v = input.value.trim(),
    n = name.value.trim()
  switch (dialog.value) {
    case 'rule':
      return commitRule()
    case 'save':
      return submitSave()
    case 'reload':
      return perform(() => api!.Control('reload'), 'Подключение перезапущено')
    case 'discard':
      reset()
      close()
      go(target.value)
      return
    case 'import':
    case 'subscribe':
      return catalog(dialog.value, n, v)
    case 'remove':
      return catalog('remove', n)
    default:
      close()
  }
}
async function browse() {
  try {
    const p = await api?.Browse()
    if (p) fields.value.processes = [fields.value.processes.trim(), p].filter(Boolean).join('\n')
  } catch {
    problem.value = 'Не удалось открыть диалог выбора.'
  }
}
const titles: Record<string, string> = {
  mode: 'Режим работы',
  offline: 'Сетевой клиент недоступен',
  remove: 'Удалить источник?',
  subscribe: 'Новая подписка',
  import: 'Добавить подключение',
  discard: 'Отменить изменения?',
  save: 'Применить правила?',
  reload: 'Перезапустить подключение?',
}
const labels: Record<string, string> = {
  remove: 'Удалить',
  subscribe: 'Добавить',
  import: 'Импортировать',
  discard: 'Отменить изменения',
  save: 'Применить',
  reload: 'Перезапустить',
}
let checking = false
onMounted(async () => {
  try {
    await load()
    log('Интерфейс запущен')
  } catch (e) {
    notify(String(e), true)
  }
  tick = window.setInterval(async () => {
    if (checking || busy.value || !api) return
    checking = true
    try {
      const next = await api.Status()
      if (!busy.value && next !== state.value) {
        state.value = next
        log(
          next === 'offline'
            ? 'Связь с клиентом потеряна'
            : next === 'connected'
              ? 'Подключено'
              : 'Отключено',
        )
      }
    } catch {
      state.value = 'offline'
    } finally {
      checking = false
    }
  }, 4000)
})
onUnmounted(() => {
  clearInterval(tick)
  clearTimeout(hide)
})
</script>
<template>
  <div class="shell" :class="{ dark }">
    <Tooltip />
    <aside>
      <div class="brand drag"><img src="./mark.svg" alt="" />zakopW</div>
      <nav>
        <button
          v-for="(n, i) in nav"
          :key="n.name"
          :class="{ active: page === i }"
          @click="go(i)"
          :disabled="busy"
        >
          <component :is="n.icon" />{{ n.name }}
        </button>
      </nav>
      <div class="foot">
        <div class="switch">
          <button
            v-for="(icon, i) in [Sun, Moon]"
            :key="i"
            :class="{ selected: dark === !!i }"
            :aria-label="i ? 'Тёмная тема' : 'Светлая тема'"
            @click="theme(!!i)"
          >
            <component :is="icon" :size="17" />
          </button>
        </div>
        <small>v0.3.0</small>
      </div>
    </aside>
    <main>
      <header class="drag" @dblclick.self="frame?.WindowToggleMaximise()">
        <h1>{{ nav[page].name }}</h1>
        <button
          class="icon push"
          :data-tip="
            connected ? 'Reload · Перезапустить подключение' : 'Reload · Перечитать правила и подключения'
          "
          aria-label="Reload"
          @click="reload"
          :disabled="busy"
        >
          <LoaderCircle v-if="busy" class="spin" :size="18" /><ListRestart v-else :size="21" />
        </button>
        <i></i>
        <button class="icon" aria-label="Свернуть" @click="frame?.WindowMinimise()">
          <Minus :size="17" />
        </button>
        <button class="icon" aria-label="Развернуть" @click="frame?.WindowToggleMaximise()">
          <Square :size="13" />
        </button>
        <button class="icon quit" aria-label="Закрыть" @click="frame?.Quit()"><X :size="18" /></button>
      </header>
      <section class="overview" v-show="page === 0">
        <div class="hero">
          <button
            class="power"
            :class="{ online: connected }"
            :aria-label="connected ? 'Отключиться' : 'Подключиться'"
            @click="power"
            :disabled="busy || !ready || (!chosen && !connected)"
          >
            <LoaderCircle v-if="busy" class="spin" /><Power v-else />
          </button>
          <div>
            <h2>{{ !ready ? 'Нет данных' : connected ? 'Подключено' : 'Отключено' }}</h2>
            <p>
              {{
                !ready
                  ? 'Повторите загрузку через Reload'
                  : connected
                    ? 'Трафик по правилам идёт через TUN'
                    : !chosen
                      ? 'Не выбрано подключение'
                      : state === 'offline'
                        ? 'Нет связи с сетевым клиентом'
                        : 'Трафик идёт напрямую'
              }}
            </p>
          </div>
        </div>
        <div class="selectors">
          <button class="panel" @click="go(1)" :disabled="busy">
            <span class="tile"><Cable /></span>
            <div class="cut">
              <small>Подключение</small><b>{{ chosen?.Label || chosen?.Host || 'Выбрать подключение' }}</b>
            </div>
            <ChevronRight class="push" :size="19" />
          </button>
          <button class="panel" @click="open('mode')" :disabled="busy">
            <span class="tile mint"><Split /></span>
            <div><small>Режим работы</small><b>Выборочный</b></div>
            <ChevronDown class="push" :size="19" />
          </button>
        </div>
        <div class="lower">
          <Traffic :connected="connected" />
          <section class="panel summary">
            <div class="row">
              <h3>Правила</h3>
              <button class="icon push" aria-label="Все правила" @click="go(3)">
                <ArrowUpRight :size="19" />
              </button>
            </div>
            <button v-for="(g, i) in groups" :key="g.key" @click="go(3)">
              <span class="tile" :class="'g' + i"><component :is="g.icon" :size="19" /></span>{{ g.name
              }}<b class="push">{{
                new Set(rules.flatMap((r) => r[g.key].map((x) => x.toLowerCase()))).size
              }}</b>
            </button>
          </section>
        </div>
      </section>
      <section :key="page" class="view" v-if="page === 1 || page === 2">
        <div class="row toolbar">
          <label class="search" v-if="page === 1"
            ><Search :size="18" /><input
              v-model="query"
              placeholder="Поиск подключений"
              aria-label="Поиск подключений"
          /></label>
          <h3 v-else>Источники подключений</h3>
          <button
            class="primary push"
            :disabled="!ready || busy"
            @click="open(page === 1 ? 'import' : 'subscribe')"
          >
            <Plus :size="18" />{{ page === 1 ? 'Добавить подключение' : 'Добавить подписку' }}
          </button>
        </div>
        <div class="scroll panel">
          <div v-if="page === 1 ? !list.length : !sources.length" class="empty">
            <span class="tile"><Cable v-if="page === 1" /><Layers3 v-else /></span>
            <h3>{{ query ? 'Ничего не найдено' : page === 1 ? 'Нет подключений' : 'Нет подписок' }}</h3>
            <p>
              {{
                query
                  ? 'Измените запрос'
                  : page === 1
                    ? 'Импортируйте ссылку или добавьте подписку'
                    : 'Добавьте HTTPS-ссылку на список подключений'
              }}
            </p>
            <button class="link" v-if="page === 1 && !query" @click="go(2)">
              К подпискам <ArrowRight :size="16" />
            </button>
          </div>
          <template v-else-if="page === 1">
            <div class="item" v-for="s in list" :key="s.ID">
              <span class="tile"><Globe2 :size="20" /></span>
              <div class="cut">
                <b>{{ s.Label || s.Host }}</b
                ><small>{{ s.Scheme.toUpperCase() }} · {{ s.Host }}:{{ s.Port }} · {{ s.Source }}</small>
              </div>
              <button
                class="push"
                :class="s.Selected ? 'link' : 'secondary'"
                :disabled="busy || connected"
                @click="catalog('select', s.Selected ? 'none' : s.ID)"
                :data-tip="s.Selected ? 'Снять выбор' : 'Использовать подключение'"
              >
                <Check v-if="s.Selected" :size="16" />{{ s.Selected ? 'Выбрано' : 'Выбрать' }}
              </button>
              <button
                v-if="!s.Subscription"
                class="icon"
                data-tip="Удалить источник"
                aria-label="Удалить источник"
                :disabled="busy"
                @click="open('remove', s.Source)"
              >
                <Trash2 :size="17" />
              </button>
            </div>
          </template>
          <template v-else>
            <div v-for="s in sources" :key="s" class="item">
              <span class="tile mint"><Layers3 :size="20" /></span>
              <div class="cut">
                <b>{{ s }}</b
                ><small>Подключений в подписке · {{ count(s) }}</small>
              </div>
              <button class="secondary push" :disabled="busy" @click="catalog('refresh', s)">
                <RefreshCw :size="16" />Обновить
              </button>
              <button
                class="icon"
                data-tip="Удалить источник"
                aria-label="Удалить источник"
                :disabled="busy"
                @click="open('remove', s)"
              >
                <Trash2 :size="17" />
              </button>
            </div>
          </template>
        </div>
        <small v-if="page === 1 && connected"
          >Чтобы выбрать другое подключение, отключитесь на экране обзора.</small
        >
      </section>
      <section class="view rules" v-if="page === 3">
        <div class="row toolbar">
          <div>
            <h3>Порядок применения</h3>
            <small>Сверху вниз до первого совпадения. Остальной трафик идёт напрямую.</small>
          </div>
          <button class="primary push" :disabled="!ready || busy" @click="edit()">
            <Plus :size="18" />Добавить правило
          </button>
        </div>
        <div class="scroll panel">
          <div v-if="!draft.length" class="empty">
            <span class="tile"><Split /></span>
            <h3>Пока нет правил</h3>
            <p>Объедините процессы, домены и IP в одном правиле. Достаточно совпадения любого условия.</p>
          </div>
          <TransitionGroup name="reorder" tag="div">
            <div class="item rule" v-for="(r, i) in draft" :key="keyFor(r)">
              <span class="position">{{ i + 1 }}</span>
              <button class="ruleName" @click="edit(i)" :disabled="busy">
                <b class="cut">{{ r.name || 'Правило ' + (i + 1) }}</b>
                <span class="filters">
                  <template v-for="g in groups" :key="g.key">
                    <small v-if="r[g.key].length" :data-tip="r[g.key].slice(0, 8).join(' · ')"
                      ><component :is="g.icon" :size="14" />{{ g.name }} · {{ r[g.key].length }}</small
                    >
                  </template>
                </span>
              </button>
              <span class="badge" :class="r.action"
                ><component :is="actions[r.action].icon" :size="15" />{{ actions[r.action].label }}</span
              >
              <div class="tools">
                <button
                  v-for="d in [-1, 1]"
                  :key="d"
                  class="icon"
                  :disabled="busy || !draft[i + d]"
                  :data-tip="d === -1 ? 'Выше' : 'Ниже'"
                  :aria-label="d === -1 ? 'Выше' : 'Ниже'"
                  @click="move(i, d)"
                >
                  <component :is="d === -1 ? ArrowUp : ArrowDown" :size="16" />
                </button>
                <button
                  class="icon"
                  data-tip="Изменить"
                  aria-label="Изменить"
                  :disabled="busy"
                  @click="edit(i)"
                >
                  <Pencil :size="16" />
                </button>
                <button
                  class="icon"
                  data-tip="Удалить"
                  aria-label="Удалить"
                  :disabled="busy"
                  @click="draft.splice(i, 1)"
                >
                  <Trash2 :size="16" />
                </button>
              </div>
            </div>
          </TransitionGroup>
        </div>
        <div v-if="fullDraft" class="explain">
          <Info :size="16" />Поиск по строке включает проверку всех системных DNS-запросов. Только
          совпадения получают FakeIP.
        </div>
        <div class="row actions">
          <Info :size="18" /><small>При применении правил активные соединения TUN прервутся.</small>
          <button class="secondary push" :disabled="!dirty || busy" @click="reset">Отменить</button>
          <button
            class="primary"
            :disabled="!dirty || busy"
            @click="connected ? open('save') : submitSave()"
          >
            Сохранить
          </button>
        </div>
      </section>

      <section class="view" v-if="page === 4">
        <div class="row">
          <h3>События с момента запуска окна</h3>
          <button class="secondary push" @click="logs = []">Очистить</button>
        </div>
        <div class="scroll panel">
          <div v-if="!logs.length" class="empty"><ScrollText />Журнал пуст</div>
          <div v-for="(l, i) in logs" :key="i" class="item">
            <small>{{ l.time }}</small
            ><AlertTriangle v-if="l.bad" class="bad" :size="17" /><CheckCircle2
              v-else
              class="ok"
              :size="17"
            />{{ l.text }}
          </div>
        </div>
      </section>
      <section class="view" v-if="page === 5">
        <div class="panel">
          <div class="item">
            <Sun /><b>Тема оформления</b>
            <div class="tabs push">
              <button :class="{ selected: !dark }" @click="theme(false)">Светлая</button
              ><button :class="{ selected: dark }" @click="theme(true)">Тёмная</button>
            </div>
          </div>
          <div class="item">
            <Network />
            <div>
              <b>Сетевой клиент</b><small>Управление Selective TUN доступно в лабораторной VM.</small>
            </div>
            <b class="push">{{ state === 'offline' ? 'Недоступен' : connected ? 'Подключён' : 'Готов' }}</b>
          </div>
          <div class="item">
            <ShieldCheck />
            <div>
              <b>Локальное хранение</b
              ><small
                >Каталог защищён Windows DPAPI. Правила хранятся отдельно в %LOCALAPPDATA%\zakopW.</small
              >
            </div>
          </div>
        </div>
      </section>
    </main>
    <dialog :class="{ editor: dialog === 'rule' }" ref="box" @cancel.prevent="!busy && close()">
      <form @submit.prevent="submit">
        <div class="row">
          <h3>
            {{ dialog === 'rule' ? (index < 0 ? 'Новое правило' : 'Изменить правило') : titles[dialog] }}
          </h3>
          <button
            class="icon push"
            type="button"
            aria-label="Закрыть диалог"
            :disabled="busy"
            @click="close"
          >
            <X :size="19" />
          </button>
        </div>
        <template v-if="dialog === 'import' || dialog === 'subscribe'">
          <label
            >Имя источника<input
              v-model.trim="name"
              required
              maxlength="64"
              pattern="[a-zA-Z0-9_\-]+"
              placeholder="MyConnections"
              autocomplete="off"
          /></label>
          <small>Латиница, цифры, дефис или подчёркивание</small>
          <label
            >{{ dialog === 'import' ? 'Ссылки на подключения или Base64' : 'Ссылка на подписку' }}
            <textarea
              v-model="input"
              :class="{ secret: !visible }"
              :rows="dialog === 'import' ? 4 : 2"
              autocomplete="off"
              spellcheck="false"
              required
              :placeholder="dialog === 'import' ? 'Одна ссылка на строку' : 'https://…'"
            ></textarea>
          </label>
          <button class="link" type="button" @click="visible = !visible">
            <component :is="visible ? EyeOff : Eye" :size="16" />{{ visible ? 'Скрыть' : 'Показать' }}
          </button>
        </template>
        <template v-else-if="dialog === 'rule'">
          <div class="ruleTop">
            <label
              >Название<input v-model.trim="name" maxlength="96" placeholder="Например, Работа"
            /></label>
            <div>
              Действие<Choice
                label="Действие"
                :model-value="action"
                @update:model-value="action = $event as Action"
                :options="Object.values(actions)"
              />
            </div>
          </div>
          <div class="explain">
            <Info :size="16" />Любое совпадение (ИЛИ) · Вставляйте списки по одному значению на строку
          </div>
          <div v-for="g in groups" :key="g.key" class="ruleField">
            <label :for="g.key"><component :is="g.icon" :size="17" />{{ g.name }}</label>
            <textarea
              :id="g.key"
              v-model="fields[g.key]"
              :placeholder="g.example"
              rows="2"
              autocomplete="off"
              spellcheck="false"
            />
            <button
              v-if="g.key === 'processes'"
              type="button"
              class="icon"
              aria-label="Выбрать EXE"
              data-tip="Выбрать EXE по полному пути"
              @click="browse"
            >
              <FolderOpen :size="18" />
            </button>
            <small>{{ g.hint }}</small>
            <small v-if="g.key === 'domains' && fullDNS" class="scopeNotice"
              >Для поиска по строке DNS Manager проверяет все системные DNS-запросы при подключении.</small
            >
          </div>
        </template>
        <template v-else-if="dialog === 'mode'">
          <div class="mode">
            <Split />
            <div><b>Выборочный</b><small>Только трафик по правилам идёт через TUN.</small></div>
            <Check class="push" />
          </div>
          <div class="mode muted">
            <Globe2 />
            <div><b>Глобальный</b><small>Пока недоступен в этом клиенте.</small></div>
          </div>
        </template>
        <p v-else-if="dialog === 'offline'">
          В этой сборке подключение доступно только внутри подготовленной VM с запущенным клиентом.
          Подключения и правила можно настроить заранее.
        </p>
        <p v-else-if="dialog === 'remove'">
          Будет удалён источник «{{ name }}» и все его подключения ({{ count(name) }}). Предварительно
          снимите выбор с активного подключения.
        </p>
        <p v-else-if="dialog === 'discard'">Несохранённые изменения правил будут потеряны.</p>
        <p v-else>
          Активные соединения TUN прервутся. Приложениям может потребоваться повторное подключение.
        </p>
        <p v-if="problem" class="bad" role="alert">{{ problem }}</p>
        <div class="row end">
          <button
            v-if="dialog !== 'mode' && dialog !== 'offline'"
            class="secondary"
            type="button"
            :disabled="busy"
            @click="close"
          >
            Отмена
          </button>
          <button class="primary" :disabled="busy">
            <LoaderCircle v-if="busy" class="spin" :size="17" />{{
              dialog === 'rule' ? (index < 0 ? 'Добавить' : 'Готово') : labels[dialog] || 'Понятно'
            }}
          </button>
        </div>
      </form>
    </dialog>
    <button v-if="toast && !dialog" role="status" class="toast" @click="toast = ''">{{ toast }}</button>
  </div>
</template>
