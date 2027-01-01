<script setup lang="ts">
import type { CheckResult } from './api'
import { vSmoothDialog } from './smoothDialog'
import { motionMode, motionModes } from './motion'
import { appError, isKnownError, language, t, setLanguage, translateError } from './i18n'
import { computed, reactive, ref, watch, onMounted, onUnmounted, nextTick } from 'vue'
import {
  Activity,
  Waves,
  ClipboardPaste,
  Copy,
  PackagePlus,
  PackageMinus,
  FileDown,
  FileUp,
  LogOut,
  SlidersHorizontal,
  SlidersVertical,
  LayoutGrid,
  ArrowDownWideNarrow,
  SquareStop,
  FolderPlus,
  Folder,
  Timer,
  Cable,
  Layers3,
  Link,
  Split,
  ScrollText,
  Settings,
  Sun,
  Moon,
  RefreshCw,
  CircleArrowDown,
  ListRestart,
  ArrowUp,
  ArrowDown,
  Route,
  MoveRight,
  Languages,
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
import {
  api,
  frame,
  type Preferences,
  type ServiceState,
  type SettingsFile,
  type Mode,
  type LANProxy,
  type DNS,
  type DNSProvider,
  type ReleaseInfo,
  type Rules,
  type Rule,
  type Action,
  type State,
  type SiteResult,
  type NetworkReport,
  type ZapretReport,
  type Rate,
  type Entry,
  type ConnectionGroup,
  type ConnectionFields,
  type Endpoint,
} from './api'
import SecretInput from './SecretInput.vue'
import ConnectionEditor from './ConnectionEditor.vue'
import SubscriptionUsage from './SubscriptionUsage.vue'
import Choice from './Choice.vue'
import { labelCountry, leadingFlag, exitCountry, connectionName } from './countries'
import { providers, providerName, reserve, changeProvider, selectPrimary, selectTransport } from './dns'
import Tooltip from './Tooltip.vue'
import SiteTests from './SiteTests.vue'
import Traffic from './Traffic.vue'
const nav = computed(() => [
  { name: t.value.overview, icon: LayoutGrid },
  { name: t.value.connections, icon: Cable },
  { name: t.value.subscriptions, icon: Layers3 },
  { name: t.value.rules, icon: Split },
  { name: t.value.events, icon: ScrollText },
  { name: t.value.sites, icon: Activity },
  { name: t.value.settings, icon: Settings },
])
const ruleFields = computed(
  () =>
    [
      {
        key: 'processes',
        icon: AppWindow,
        name: t.value.processes,
        hint: t.value.processHint,
        example: 'Discord.exe\nTelegram.exe',
      },
      {
        key: 'processBypass',
        icon: Ban,
        name: t.value.processBypass,
        hint: t.value.processBypassHint,
        example: 'domain:example.org\n203.0.113.0/24',
      },
      {
        key: 'domains',
        icon: Globe2,
        name: t.value.domains,
        hint: t.value.domainHint,
        example: 'goog\nequal:example.com',
      },
      {
        key: 'excludedDomains',
        icon: Ban,
        name: t.value.excludedDomains,
        hint: t.value.excludedHint,
        example: 'equal:mail.google.com\nstarts:ads.',
      },
      {
        key: 'prefixes',
        icon: Network,
        name: t.value.networks,
        hint: t.value.networkHint,
        example: '203.0.113.0/24',
      },
    ] as const,
)
const page = ref(0),
  dark = ref(localStorage.getItem('theme') === 'dark')
const advancedMode = ref(false)
const prefs = ref<Preferences>()
const service = ref<ServiceState>('')
const edition = ref('')
const version = ref('')
const release = ref<ReleaseInfo>()
const availableVersion = computed(() => {
  const info = release.value
  if (edition.value !== 'Portable' || !info) return ''
  return info.Status === 'available' || info.Status === 'failed' ? info.Version : ''
})
const updateLabel = computed(() => t.value.updateInstall + ' zakopW · v' + availableVersion.value)
const checkingRelease = ref(false)
const upgradePending = ref(false)
const updateHint = computed(() => {
  if (checkingRelease.value) return t.value.updateChecking
  switch (release.value?.Status) {
    case 'available':
      return t.value.updateAvailable + ' v' + release.value.Version
    case 'current':
      return t.value.updateCurrent
    case 'empty':
      return t.value.updateEmpty
    case 'invalid':
      return t.value.updateInvalid
    case 'failed':
      return t.value.updateFailed
    default:
      return t.value.updateSource
  }
})
async function checkRelease(force: boolean) {
  if (!api || checkingRelease.value || edition.value !== 'Portable') return
  checkingRelease.value = true
  try {
    release.value = await api.CheckUpdate(force)
  } catch {
    release.value = { Status: 'failed', Version: availableVersion.value }
  } finally {
    checkingRelease.value = false
  }
}
async function installRelease(confirmedVersion: string) {
  if (!api || busy.value || !confirmedVersion) return
  busy.value = true
  problem.value = ''
  try {
    const result = await api.InstallUpdate(confirmedVersion)
    if (result === 'restarting') return
    if (['changed', 'current', 'empty'].includes(result)) void checkRelease(true)
    problem.value =
      result === 'replace'
        ? t.value.updateReplace
        : result === 'invalid'
          ? t.value.updateInvalid
          : result === 'changed' || result === 'current'
            ? t.value.updateChanged
            : t.value.updateFailed
  } catch {
    problem.value = t.value.updateFailed
  }
  busy.value = false
}
const serviceRow = ref<HTMLElement>()
const setupLabel = computed(() =>
  service.value === 'upgrade' ? t.value.serviceUpgrade : t.value.serviceInstall,
)
const serviceText = computed(() =>
  service.value === 'upgrade'
    ? t.value.serviceUpgradeNeeded
    : service.value === 'missing'
      ? t.value.serviceMissing
      : service.value === 'conflict'
        ? t.value.serviceConflict
        : connected.value || waiting.value
          ? t.value.serviceBusy
          : state.value === 'offline'
            ? t.value.serviceStopped
            : t.value.serviceInstalled,
)
const preview = ref<SettingsFile>()
const includeCustom = ref(false)
const applyPrefs = ref(false)
async function openSettings() {
  if (!api || busy.value) return
  busy.value = true
  try {
    const file = await api.OpenSettings()
    if (!file) return
    preview.value = file
    applyPrefs.value = false
    await open('settingsImport')
  } catch (e) {
    notify(errorMessage(e), true)
  } finally {
    busy.value = false
  }
}
async function exportSettings() {
  if (!api || busy.value) return
  busy.value = true
  try {
    if (await api.ExportSettings(language.value, dark.value, includeCustom.value)) {
      close()
      notify('settingsExported')
    }
  } catch (e) {
    problem.value = messageText(errorMessage(e))
  } finally {
    busy.value = false
  }
}
const savingPref = ref(false)
const options = [
  { key: 'AutoStart', icon: AppWindow },
  { key: 'CloseToTray', icon: ArrowDown },
] as const
function chooseLanguage(lang: 'en' | 'ru') {
  setLanguage(lang)
  void api?.SetLanguage(lang)
}
async function togglePref(name: keyof Preferences) {
  if (!prefs.value || !api || savingPref.value) return
  savingPref.value = true
  try {
    await api.SetPreference(name, !prefs.value[name])
    prefs.value = await api.Preferences()
  } catch (err) {
    notify(errorMessage(err), true)
  } finally {
    savingPref.value = false
  }
}
const phase = ref('')
const waitTitle = computed(() => (phase.value === 'starting' ? t.value.connecting : t.value.waiting))
const waitMessage = computed(
  () =>
    ({
      service: t.value.waitService,
      network: t.value.waitNetwork,
      refresh: t.value.waitRefresh,
      retry: t.value.waitRetry,
    })[phase.value] ?? t.value.waitHint,
)
const waiting = computed(() => state.value === 'waiting')
const state = ref<State>('offline'),
  connected = computed(() => state.value === 'connected')
const catalogRows = ref<Entry[]>([]),
  entries = computed(() => catalogRows.value.filter((e) => !e.SourceOnly)),
  chosen = computed(() => entries.value.find((s) => s.Selected))
const mode = ref<Mode>('selective')
const defaultLAN: LANProxy = { enabled: false, address: '0.0.0.0', port: 10808 }
const lan = ref<LANProxy>({ ...defaultLAN })
const nextLAN = ref({ ...lan.value })
const singleAddress = ref(false)
const lanSettings = computed<LANProxy>(() =>
  nextLAN.value.enabled
    ? { ...nextLAN.value, address: singleAddress.value ? nextLAN.value.address : defaultLAN.address }
    : { ...lan.value, enabled: false },
)
const lanChanged = computed(
  () =>
    lanSettings.value.enabled !== lan.value.enabled ||
    lanSettings.value.address !== lan.value.address ||
    lanSettings.value.port !== lan.value.port,
)
const dns = ref<DNS>({
  protocol: '',
  provider: '',
  route: '',
  fallback: false,
})
const nextDNS = ref<DNS>({ ...dns.value })
const protocols = computed(() => ({
  '': t.value.dnsAuto,
  system: t.value.dnsSystem,
  https: 'DoH',
  tls: 'DoT',
  udp: 'UDP',
  tcp: 'TCP',
}))
const paths = computed(() => ({
  proxy: t.value.dnsProxy,
  direct: t.value.direct,
}))
const selectedCustom = computed(() =>
  nextDNS.value.custom?.find(
    (p) => p.protocol === nextDNS.value.protocol && 'custom:' + p.name === nextDNS.value.provider,
  ),
)
const backups = computed(() => providers(nextDNS.value).filter((p) => p.value !== nextDNS.value.provider))
const dnsChanged = computed(() => JSON.stringify(dns.value) !== JSON.stringify(nextDNS.value))
const editingDNS = ref('')
const provider = ref<DNSProvider>({ name: '', protocol: 'https', address: '' })
async function providerEditor(edit = false) {
  const selected = edit ? selectedCustom.value : undefined
  editingDNS.value = selected ? nextDNS.value.provider : ''
  const protocol = nextDNS.value.provider ? nextDNS.value.protocol : 'https'
  provider.value = selected ? { ...selected } : { name: '', protocol, address: '' }
  problem.value = ''
  dialog.value = 'provider'
  await nextTick()
  box.value?.querySelector<HTMLInputElement>('[data-dns-name]')?.focus()
}
function backToDNS() {
  dialog.value = 'dns'
  problem.value = ''
}
async function commitProvider() {
  const item = { ...provider.value }
  if (!item.ip) delete item.ip
  const updated = changeProvider(nextDNS.value, editingDNS.value, item)
  busy.value = true
  try {
    await api!.ValidateDNS(updated)
    nextDNS.value = updated
    backToDNS()
  } catch (err) {
    problem.value = messageText(errorMessage(err))
  } finally {
    busy.value = false
  }
}
function toggleFallback() {
  nextDNS.value.fallback = !nextDNS.value.fallback
  delete nextDNS.value.backup
}
function removeProvider() {
  nextDNS.value = changeProvider(nextDNS.value, editingDNS.value)
  backToDNS()
}
const nextMode = ref<Mode>('selective')
const globalMode = computed(() => mode.value === 'global')
const rules = ref<Rules>([])
const globalRules = ref<Rules>([])
const russiaDisabled = ref(false)
const russiaDomains = ref<string[]>([])
const editGlobal = ref(false)
const shownRules = computed(() => editGlobal.value ? globalRules.value : rules.value)
function toggleRussia() {
  return perform(() => api!.SetGlobalBypass({ russiaDisabled: !russiaDisabled.value, rules: globalRules.value }), 'saved')
}
const activeRules = computed(() => rules.value.filter((r) => !r.disabled))
const query = ref(''),
  dialog = ref(''),
  busy = ref(false),
  ready = ref(false),
  problem = ref(''),
  toast = ref<Message>()
const name = ref(''),
  input = ref(''),
  visible = ref(false),
  index = ref(-1)
type LogPart = keyof typeof t.value | { value: string | number; label?: keyof typeof t.value }
type Message = keyof typeof t.value | { error: string } | { refreshed: number; total: number } | { parts: LogPart[] }
function errorMessage(reason: unknown, fallback: Message = 'failed'): Message {
  const error = appError(reason)
  return error ? { error } : fallback
}
function messageText(msg: Message) {
  if (typeof msg === 'string') return t.value[msg]
  if ('parts' in msg)
    return msg.parts.map((p) => {
      if (typeof p === 'string') return t.value[p]
      return p.label ? t.value[p.label].trim() + ' ' + p.value : p.value
    }).join(' · ')
  if ('refreshed' in msg) return t.value.refreshSummary + ' ' + msg.refreshed + ' / ' + msg.total
  return translateError(msg.error)
}
const logs = ref<{ time: Date; message: Message; bad: boolean }[]>([])
const zapretCondition = '(not localAddr == 172.31.254.1 and not localAddr == fd73:616b:6f70::1)'
const zapretMessages = {
  missing: 'diagZapretMissing', unknown: 'diagZapretUnknown',
  legacy: 'diagZapretLegacy', custom: 'diagZapretCustom',
  raw: 'diagZapretRaw', file: 'diagZapretFile', changed: 'diagZapretChanged', saved: 'diagZapretSaved',
} as const
const zapret = ref<ZapretReport>()
const zapretDialog = ref<ZapretReport>()
const zapretInfoOnly = computed(() => zapretDialog.value?.Issue === 'saved' || zapretDialog.value?.Issue === 'changed')
const zapretOption = computed(() => zapretDialog.value?.Issue === 'missing'
  ? `--wf-raw-filter="${zapretCondition}"` : zapretCondition)
function showZapret() {
  zapretDialog.value = zapret.value
  return open('zapret')
}
function logZapret() {
  const report = zapret.value
  if (!report?.Issue) return
  const parts: LogPart[] = [{ value: report.Legacy ? 'zapret 1' : 'zapret 2' }]
  if (report.Service) parts.push('diagZapretService')
  parts.push(zapretMessages[report.Issue])
  log({ parts }, report.Issue !== 'saved')
}
const checkZapret = computed(() => ready.value && !globalMode.value &&
  activeRules.value.some(r => r.action === 'proxy' && r.processes.length > 0))
let checkingZapret = false
async function refreshZapret() {
  if (!api || checkingZapret || !checkZapret.value) return
  checkingZapret = true
  try {
    const result = await api.ZapretStatus()
    const last = zapret.value
    if (!checkZapret.value || (result.Issue === last?.Issue && result.Legacy === last.Legacy && result.Service === last.Service)) return
    zapret.value = result
    logZapret()
  } catch {
    // An unavailable local check must not change the connection state.
  } finally {
    checkingZapret = false
  }
}
watch(checkZapret, enabled => {
  if (enabled) void refreshZapret()
  else zapret.value = undefined
})
async function copyZapret() {
  if (zapretInfoOnly.value) return close()
  if (frame && await frame.ClipboardSetText(zapretOption.value).catch(() => false)) {
    close()
    notify('zapretCopied')
  } else problem.value = t.value.zapretCopyFailed
}
const folders = ref<ConnectionGroup[]>([])
const filter = ref('all'),
  destination = ref('')
const folder = (id: string) => folders.value.find((g) => g.ID === id)
const groupOptions = computed(() => [
  { value: '', label: t.value.noGroup },
  ...folders.value.map((g) => ({ value: g.ID, label: g.Name })),
])
const createSourceGroup = ref(false)
const deleteMembers = ref(false)
const filterOptions = computed(() => [{ value: 'all', label: t.value.allGroups }, ...groupOptions.value])
const currentGroup = computed(() => folder(filter.value))
const remembered = computed(() =>
  entries.value.find((s) => !s.Unsupported && !s.Selected && s.ID === currentGroup.value?.Last),
)
const moveItem = computed(() => entries.value.find((s) => s.ID === name.value))
const moveOptions = computed(() => [
  {
    value: 'inherit',
    label:
      t.value.inheritGroup + ' · ' + (folder(moveItem.value?.SourceGroup ?? '')?.Name ?? t.value.noGroup),
  },
  ...groupOptions.value,
])
const testMode = ref<'https' | 'tcp'>('https')
const testOptions = [
  { label: 'HTTPS', value: 'https' },
  { label: 'TCP', value: 'tcp' },
]
const sorted = ref(false)
const measurements = ref<Record<'https' | 'tcp', Record<string, CheckResult>>>({
  https: {},
  tcp: {},
})
const timings = computed(() => measurements.value[testMode.value])
function latencyText(ms: number) {
  return ms > 0 ? ms + ' ' + t.value.ms : ms < 0 ? t.value.latencyFail : t.value.uncheckedMember
}
function timingText(r: CheckResult) {
  if (r.Partial && r.Millis < 0) return t.value.partialCheck
  const members = r.Members
  const summary =
    members && !r.Partial ? ' · ' + members.filter((ms) => ms > 0).length + '/' + members.length : ''
  return latencyText(r.Millis) + summary
}
const countryCache = 'exit-countries'
function savedCountries(): Record<string, string> {
  try {
    const cache = JSON.parse(localStorage.getItem(countryCache) ?? '{}')
    return Object.fromEntries(
      Object.entries(cache).filter(([, v]) => typeof v === 'string' && exitCountry(v)),
    ) as Record<string, string>
  } catch {
    return {}
  }
}
const exits = ref(savedCountries())
function cacheCountry(id: string, code: string) {
  const row = entries.value.find((s) => s.ID === id)
  if (!row || leadingFlag(row.Label) || !exitCountry(code)) return
  exits.value[id] = code
}
watch(
  exits,
  (value) => {
    try {
      localStorage.setItem(countryCache, JSON.stringify(value))
    } catch {
      /* Storage may be read-only. */
    }
  },
  { deep: true },
)
const activeLookup = computed(() =>
  connected.value && chosen.value && !leadingFlag(chosen.value.Label) ? chosen.value.ID : '',
)
let locating = false
async function locateActive() {
  if (!api || locating) return
  locating = true
  try {
    let id = activeLookup.value
    while (id) {
      const code = await api.ActiveCountry(id).catch(() => '')
      if (id === activeLookup.value) {
        cacheCountry(id, code)
        break
      }
      id = activeLookup.value
    }
  } finally {
    locating = false
  }
}
watch(activeLookup, locateActive)
const declared = computed(() => new Map(entries.value.map((s) => [s.ID, labelCountry(s.Label, s.Host)])))
function country(entry: Entry) {
  return leadingFlag(entry.Label) ?? exitCountry(exits.value[entry.ID]) ?? declared.value.get(entry.ID)
}
const shownAddress = ref('')
function address(entry: Endpoint) {
  return (entry.Host.includes(':') ? '[' + entry.Host + ']' : entry.Host) + ':' + entry.Port
}
const labelsByID = computed(() => {
  const indexes = new Map<string, number>()
  return new Map(
    entries.value.map((s) => {
      const index = (indexes.get(s.Source) ?? 0) + 1
      indexes.set(s.Source, index)
      const label = s.Label?.trim() || ''
      const fallback = s.Source + ' · ' + index
      const text =
        label && label !== s.Host && label !== address(s) ? connectionName(label) || fallback : fallback
      return [
        s.ID,
        (s.Endpoints ?? [s])
          .reduce((value, m) => (m.Host ? value.replaceAll(m.Host, '•••') : value), text)
          .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '•••'),
      ] as const
    }),
  )
})
function protocol(entry: Endpoint & { Endpoints?: Endpoint[]; FinalMask?: boolean }) {
  if (entry.Scheme === 'balancer')
    return [t.value.balancer, entry.Endpoints && 'leastLoad × ' + entry.Endpoints.length]
      .filter(Boolean)
      .join(' · ')
  const transport = entry.Transport === 'grpc' ? 'gRPC' : entry.Transport?.toUpperCase()
  return [entry.Scheme.toUpperCase(), transport, entry.FinalMask && 'FinalMask'].filter(Boolean).join(' · ')
}
function title(entry: Entry) {
  return labelsByID.value.get(entry.ID) ?? entry.Source
}
const selectiveTargets = computed(() => {
  const ids = new Set<string>()
  if (!globalMode.value) {
    for (const r of activeRules.value) {
      if (r.connection && (r.processes.length || r.prefixes.length || r.domains.some(enabledDomain))) {
        ids.add(r.connection)
      }
    }
  }
  return ids
})
function usesRuleConnection(id: string) {
  return advancedMode.value && selectiveTargets.value.has(id)
}
const ruleConnection = ref('')
const showRuleConnection = computed(() => advancedMode.value && action.value === 'proxy')
type RuleOption = { value: string; label: string; flag?: string; icon?: typeof Globe2 }
const ruleConnections = computed(() => {
  const options = new Map<string, RuleOption>()
  for (const s of entries.value) {
    if (s.Unsupported) continue
    const region = country(s)
    options.set(s.ID, {
      value: s.ID,
      label: [title(s), region?.[language.value], protocol(s), s.Source].filter(Boolean).join(' · '),
      flag: region?.flag,
      icon: region ? undefined : Globe2,
    })
  }
  return options
})
const ruleOptions = computed(() => {
  const main = chosen.value && ruleConnections.value.get(chosen.value.ID)
  const options: RuleOption[] = [{ value: '', label: t.value.mainConnection, flag: main?.flag, icon: main?.icon }]
  if (ruleConnection.value && !ruleConnections.value.has(ruleConnection.value)) {
    options.push({ value: ruleConnection.value, label: t.value.missingConnection, icon: AlertTriangle })
  }
  return options.concat(Array.from(ruleConnections.value.values()))
})
function removing(s: Entry) {
  return dialog.value === 'deleteGroup'
    ? deleteMembers.value && s.Group === input.value
    : dialog.value === 'remove' && s.Source === name.value
}
const removingTarget = computed(
  () => advancedMode.value && entries.value.some((s) => removing(s) && rules.value.some((r) => r.connection === s.ID)),
)
const removalHint = computed(() => {
  if (!chosen.value || !removing(chosen.value)) return ''
  const next = entries.value.find((s) => !s.Unsupported && !removing(s))
  const live = connected.value || waiting.value
  if (!next) return live ? t.value.removeStop : ''
  return (live ? t.value.removeReconnect : t.value.removeSwitch).replace('{name}', () => title(next))
})
function issue(s: { Issue?: string }) {
  const reasons: Record<string, string> = {
    insecure: t.value.insecureTLS,
    host: t.value.badEndpoint,
    placeholder: t.value.missingAddress,
    balance: t.value.invalidPool,
    extra: t.value.invalidExtra,
    sni: t.value.badSNI,
    uuid: t.value.badUUID,
    path: t.value.badPath,
    port: t.value.badPort,
    grpc: t.value.refreshTransport,
    xhttp: t.value.refreshTransport,
    mask: t.value.maskUnavailable,
    noFragment: t.value.noFragment,
    protocol: t.value.protocolUnavailable,
  }
  return reasons[s.Issue || ''] ?? t.value.unsupportedHint
}
function canMeasure(s: Entry) {
  return !s.Unsupported && (testMode.value === 'https' || s.Scheme !== 'hysteria2')
}
const job = ref<{ done: number; total: number; stop: boolean } | null>(null)
const pending = ref<string[]>([])
const staleChecks = new Set<string>()
function invalidateMeasurements(id: string) {
  if (pending.value.includes(id)) staleChecks.add(id)
  delete measurements.value.https[id]
  delete measurements.value.tcp[id]
}
function stopChecks() {
  if (!job.value) return
  job.value.stop = true
  void api?.CancelChecks().catch(() => {})
}
async function measure(rows: Entry[], full = false) {
  if (job.value || diagnosing.value || !api) return
  const mode = testMode.value
  if (mode === 'https' && service.value && service.value !== 'installed') return open('serviceNeed')
  const queue = rows.filter(canMeasure).map((s) => s.ID)
  if (!queue.length) return
  job.value = { done: 0, total: queue.length, stop: false }
  try {
    for (let i = 0; i < queue.length && !job.value.stop; i += 3) {
      pending.value = queue.slice(i, i + 3)
      staleChecks.clear()
      const results =
        full && rows[0].Endpoints?.length
          ? await api.CheckConnection(rows[0].ID, mode)
          : await api.CheckConnections(pending.value, mode)
      if (job.value.stop) break
      for (const r of results) {
        // A refresh can replace or reorder members while a full test is running.
        if (staleChecks.has(r.ID)) continue
        measurements.value[mode][r.ID] = r
        if (mode === 'https' && r.Millis > 0) cacheCountry(r.ID, r.Country)
      }
      job.value.done += pending.value.length
    }
  } catch (e) {
    if (!job.value.stop) notify(errorMessage(e), true)
  } finally {
    pending.value = []
    job.value = null
  }
}
function selectConnection(s: Entry) {
  if (s.Unsupported || s.SourceOnly) return
  return perform(
    () => api!.Catalog('select', s.Selected ? 'none' : s.ID, ''),
    connected.value ? 'switched' : 'updated',
  )
}
function updateCatalog(data: { Entries: Entry[]; Groups: ConnectionGroup[]; Revision: number }) {
  for (const source of refreshErrors.value.keys()) {
    const row = data.Entries.find((e) => e.Subscription && e.Source === source)
    if (!row || row.Schedule.Updated !== schedule(source)?.Updated) refreshErrors.value.delete(source)
  }
  const before = new Map(catalogRows.value.map((s) => [s.ID, s]))
  for (const s of data.Entries) {
    const prev = before.get(s.ID)
    if (!prev || (!prev.Endpoints && !s.Endpoints)) continue
    if (
      prev.Schedule?.Updated !== s.Schedule?.Updated ||
      JSON.stringify(prev.Endpoints) !== JSON.stringify(s.Endpoints)
    ) {
      invalidateMeasurements(s.ID)
    }
  }
  catalogRows.value = data.Entries
  const allowed = new Set(data.Entries.filter((s) => !leadingFlag(s.Label)).map((s) => s.ID))
  for (const id of Object.keys(exits.value)) if (!allowed.has(id)) delete exits.value[id]
  folders.value = data.Groups ?? []
  revision.value = data.Revision
  if (filter.value && filter.value !== 'all' && !folder(filter.value)) filter.value = 'all'
}
const visibleRows = computed(() =>
  entries.value.filter(
    (s) =>
      (filter.value === 'all' || (s.Group || '') === filter.value) &&
      [
        s.Host,
        s.Endpoints?.map((m) => m.Host + ' ' + protocol(m)).join(' '),
        s.Label,
        title(s),
        country(s)?.code,
        country(s)?.[language.value],
        protocol(s),
        s.Source,
        folder(s.Group)?.Name,
      ]
        .join(' ')
        .toLowerCase()
        .includes(query.value.toLowerCase()),
  ),
)
function order(id: string) {
  const result = timings.value[id]
  if (!result || (result.Partial && result.Millis < 0)) return Number.MAX_SAFE_INTEGER - 1
  return result.Millis > 0 ? result.Millis : Number.MAX_SAFE_INTEGER
}
const list = computed(() =>
  sorted.value ? [...visibleRows.value].sort((a, b) => order(a.ID) - order(b.ID)) : visibleRows.value,
)
const folded = ref<string[]>([])
try {
  const ids: unknown = JSON.parse(localStorage.getItem('foldedGroups') || '[]')
  if (Array.isArray(ids)) folded.value = ids.filter((id) => typeof id === 'string')
} catch {}
function fold(id: string) {
  const key = id || 'none'
  const next = new Set(folded.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  folded.value = [...next].filter((k) => k === 'none' || folder(k))
  try {
    localStorage.setItem('foldedGroups', JSON.stringify(folded.value))
  } catch {}
}
const sections = computed(() => {
  const buckets = new Map<string, Entry[]>()
  for (const s of list.value) {
    const key = s.Group || ''
    if (!buckets.has(key)) buckets.set(key, [])
    buckets.get(key)!.push(s)
  }
  return [...folders.value, { ID: '', Name: t.value.noGroup }]
    .filter(
      (g) => buckets.has(g.ID) || (!query.value && g.ID && (filter.value === 'all' || filter.value === g.ID)),
    )
    .map((g) => ({
      ...g,
      rows: buckets.get(g.ID) ?? [],
      expanded: !!query.value || !folders.value.length || !folded.value.includes(g.ID || 'none'),
    }))
})
const sources = computed(() =>
  Array.from(new Set(catalogRows.value.filter((s) => s.Subscription).map((s) => s.Source))),
)
const follow = ref(false)
const originalSource = ref('')
const refreshing = ref('')
const refreshProgress = ref('')
const refreshErrors = ref(new Map<string, Message>())
async function refreshSource(source?: string) {
  if (busy.value || !api) return
  const queue = source ? [source] : [...sources.value]
  busy.value = true
  let done = 0
  try {
    for (const [i, name] of queue.entries()) {
      refreshing.value = name
      if (!source) refreshProgress.value = i + 1 + ' / ' + queue.length
      refreshErrors.value.delete(name)
      try {
        await api.Catalog('refresh', name, '')
        done++
      } catch (e) {
        refreshErrors.value.set(name, errorMessage(e))
      }
    }
    await load()
    const result = source
      ? (refreshErrors.value.get(source) ?? 'subscriptionUpdated')
      : { refreshed: done, total: queue.length }
    notify(result, done !== queue.length)
  } catch (e) {
    notify(errorMessage(e), true)
  } finally {
    refreshProgress.value = refreshing.value = ''
    busy.value = false
  }
}
const hours = ref<number | ''>('')
const schedule = (source: string) => catalogRows.value.find((e) => e.Source === source)?.Schedule
const savedSchedule = computed(() => (input.value.trim() ? undefined : schedule(originalSource.value)))
function scheduleError(source: string) {
  switch (schedule(source)?.Failure) {
    case 'selection':
      return t.value.scheduleSelection
    case 'rate':
      return t.value.scheduleRate
    case 'timeout':
      return t.value.scheduleTimeout
    case 'certificate':
      return t.value.scheduleCertificate
    case 'format':
      return t.value.scheduleFormat
    default:
      return t.value.scheduleFailed
  }
}
function frequency(source: string) {
  const plan = schedule(source)
  const h = plan?.Follow ? plan.ServerHours : plan?.Hours
  return h
    ? (plan?.Follow ? t.value.scheduleServer : t.value.interval) + ' · ' + h + ' ' + t.value.scheduleUnit
    : t.value.scheduleOff
}
const revision = ref(0)
const count = (n: string) => entries.value.filter((s) => s.Source === n).length
const box = ref<HTMLDialogElement>()
let tick: number, hide: number
function theme(d: boolean) {
  dark.value = d
  localStorage.setItem('theme', d ? 'dark' : 'light')
}
const detailed = ref(false)
const diagnosing = ref(false)
let diagnosticEpoch = 0
let runningEpoch = -1
let generation = 0
let noStats = false
let samples = 0, peakUp = 0, peakDown = 0, lastActivity = ''
function resetSamples() {
  samples = peakUp = peakDown = 0
  lastActivity = ''
}
function invalidateDiagnostics(silent = false) {
  if (!silent && runningEpoch === diagnosticEpoch && detailed.value) log('diagStale', true)
  diagnosticEpoch++
  resetSamples()
}
watch([state, mode, revision, () => chosen.value?.ID], () => {
  invalidateDiagnostics()
  if (!connected.value) {
    generation = 0
    noStats = false
  }
}, { flush: 'sync' })
function toggleDetails() {
  detailed.value = !detailed.value
  invalidateDiagnostics(true)
  generation = 0
  noStats = false
  log(detailed.value ? 'logOn' : 'logOff')
  if (detailed.value) logSummary()
}
// Reuse the overview's samples. Another poll would reset the rate interval.
function logSample(rate: Rate | null) {
  if (!detailed.value || !connected.value) return
  if (!rate) {
    if (!noStats) log('diagNoStats', true)
    noStats = true
    resetSamples()
    return
  }
  if (noStats || generation !== rate.Generation) {
    const changed = generation !== 0 && generation !== rate.Generation
    if (changed) invalidateDiagnostics()
    generation = rate.Generation
    noStats = false
    log({ parts: [{ label: changed ? 'diagRestart' : 'diagSession', value: '#' + generation }] })
  }
  peakUp = Math.max(peakUp, rate.Up)
  peakDown = Math.max(peakDown, rate.Down)
  if (++samples < 10) return
  const activity = peakDown ? 'diagTraffic' : peakUp ? 'diagSent' : 'diagIdle'
  if (activity !== lastActivity) {
    const parts: LogPart[] = [activity]
    if (peakUp || peakDown) parts.push({ value: '↓ ' + peakDown + ' B/s' }, { value: '↑ ' + peakUp + ' B/s' })
    log({ parts }, activity === 'diagSent')
    lastActivity = activity
  }
  samples = peakUp = peakDown = 0
}
function logNetwork(report: NetworkReport) {
  if (/^v?\d+\.\d+\.\d+$/.test(report.NetworkVersion))
    log({ parts: [{ value: 'zakopW ' + version.value }, { value: 'Network ' + report.NetworkVersion }] })
  const labels = {
    TUN: 'diagTun', Routes: 'diagRoutes', Driver: 'diagDriver',
    Marker: 'diagMarker', LocalDNS: 'diagLocal', SystemDNS: 'diagSystem',
  } as const
  const results = {
    ok: 'diagOK', failed: 'diagFailed', unknown: 'diagUnknown', timeout: 'testTimeout',
    fake: 'diagFake', empty: 'diagEmpty', unexpected: 'diagUnexpected',
  } as const
  for (const key of Object.keys(labels) as (keyof typeof labels)[]) {
    const result = report[key]
    if (result) log({ parts: [labels[key], results[result]] }, result !== 'ok' && result !== 'fake')
  }
}
async function copyReport() {
  // Exclude free-form errors, catalog messages and UI toasts. Only the
  // diagnostic builders above can produce structured journal parts.
  const lines = ['zakopW ' + version.value]
  for (const { time, message, bad } of [...logs.value].reverse()) {
    if (typeof message === 'string') {
      if (!message.startsWith('diag') && !['connected', 'disconnected', 'lost', 'waiting', 'logOn', 'logOff'].includes(message)) continue
    } else if ('error' in message) {
      if (!isKnownError(message.error)) continue
    } else if (!('parts' in message)) continue
    lines.push(time.toLocaleTimeString(language.value) + (bad ? '  !  ' : '  ') + messageText(message))
  }
  try {
    if (!frame || !(await frame.ClipboardSetText(lines.join('\r\n')))) return notify('diagCopyFailed', true)
    notify('reportCopied')
  } catch {
    notify('diagCopyFailed', true)
  }
}
async function diagnose() {
  if (!api || !connected.value || !detailed.value || diagnosing.value || busy.value || job.value) return
  const epoch = diagnosticEpoch
  runningEpoch = epoch
  const id = chosen.value?.ID
  diagnosing.value = true
  logSummary()
  log('diagBegin')
  try {
    const [network, site, proxy] = await Promise.allSettled([
      api.DiagnoseNetwork(), api.CheckSite('cloudflare'),
      id ? api.CheckConnections([id], 'https') : Promise.resolve([] as CheckResult[]),
    ])
    if (!detailed.value || epoch !== diagnosticEpoch) return
    if (network.status === 'fulfilled') logNetwork(network.value)
    else log('diagError', true)
    if (site.status === 'fulfilled') logSite(0, site.value)
    else log({ parts: [{ value: 'Cloudflare' }, 'diagUnknown'] }, true)
    const check = proxy.status === 'fulfilled' ? proxy.value.find(r => r.ID === id) : undefined
    const result = !check ? 'diagUnknown' : check.Millis > 0 ? 'diagOK' : check.Partial ? 'partialCheck' : 'diagFailed'
    const parts: LogPart[] = ['diagProxy', result]
    if (check && check.Millis > 0) parts.push({ value: check.Millis + ' ms' })
    log({ parts }, result !== 'diagOK')
  } catch {
    if (detailed.value && epoch === diagnosticEpoch) log('diagError', true)
  } finally {
    runningEpoch = -1
    diagnosing.value = false
  }
}
function logSite(position: number, result: SiteResult) {
  const status = {
    ok: 'testSuccess', restricted: 'testRestricted', limited: 'testLimit', redirect: 'testRedirect',
    failed: 'testFailed', dns: 'testDNS', timeout: 'testTimeout',
  } as const
  const parts: LogPart[] = [position ? { label: 'logSite', value: '#' + position } : { value: 'Cloudflare' }, status[result.State]]
  if (result.Path) parts.push(result.Path === 'tun' ? 'testTunnel' : 'testOutside')
  if (result.Status) parts.push({ value: 'HTTP ' + result.Status })
  if (result.Millis) parts.push({ value: result.Millis + ' ms' })
  log({ parts }, result.State !== 'ok')
}
function logSummary() {
  logZapret()
  if (detailed.value && !globalMode.value) {
    const limit = 12
    if (rules.value.length > limit) log({ parts: [{ label: 'diagMore', value: rules.value.length - limit }] })
    for (let i = Math.min(rules.value.length, limit) - 1; i >= 0; i--) logRule(rules.value[i], i + 1)
  }
  const protocol = dns.value.protocol
  const parts: LogPart[] = [state.value, mode.value, { value: 'DNS' },
    protocol ? protocol === 'system' ? 'dnsSystem' : { value: protocols.value[protocol] } : 'dnsAuto']
  if (!globalMode.value) {
    if ((protocol && protocol !== 'system') || activeRules.value.some(r => r.domains.some(needsFullDNS)))
      parts.push('logRootDNS')
    parts.push({ label: 'rules', value: activeRules.value.length + '/' + rules.value.length })
    for (const action of ['proxy', 'direct', 'block'] as const)
      parts.push({ label: action, value: activeRules.value.filter(r => r.action === action).length })
  }
  if (detailed.value && dns.value.route) {
    parts.push({ value: 'DNS' }, dns.value.route === 'proxy' ? 'dnsProxy' : 'direct')
    if (dns.value.fallback) parts.push('dnsBackup')
  }
  log({ parts })
  if (service.value === 'upgrade') log('serviceUpgradeNeeded', true)
}
function logRule(r: Rule, position: number) {
  const parts: LogPart[] = [{ label: 'rule', value: position }, r.action]
  const domains = conditions(r, 'domains').length
  const missing = advancedMode.value && r.action === 'proxy' && r.connection && !ruleConnections.value.has(r.connection)
  const empty = !domains && !r.processes.length && !r.prefixes.length
  if (r.disabled) parts.push('logInactive')
  else if (empty) parts.push('logNoMatch')
  else {
    parts.push({ value: 'EXE ' + r.processes.length }, { label: 'domains', value: domains }, { value: 'IP ' + r.prefixes.length })
    for (const key of ['excludedDomains', 'processBypass'] as const) {
      const count = conditions(r, key).length
      if (count) parts.push({ label: key, value: count })
    }
    if (missing) parts.push('missingConnection')
    if (detailed.value && conditions(r, 'excludedDomains').length && (r.processes.length || r.prefixes.length))
      parts.push('diagExcluded')
  }
  log({ parts }, !r.disabled && (empty || !!missing))
}
function log(message: Message, bad = false) {
  logs.value.unshift({ message, bad, time: new Date() })
  logs.value.length = Math.min(200, logs.value.length)
}
function notify(text: Message, bad = false) {
  log(text, bad)
  toast.value = text
  clearTimeout(hide)
  hide = window.setTimeout(() => (toast.value = undefined), bad ? 6500 : 3200)
}
function freeSource(prefix: string) {
  const used = new Set(catalogRows.value.map((e) => e.Source.toLowerCase()))
  let i = 1
  while (used.has(prefix.toLowerCase() + '-' + i)) i++
  return prefix + '-' + i
}
async function paste() {
  if (!api || !ready.value || dialog.value || busy.value) return
  busy.value = true
  try {
    const data = await api.Paste()
    if (!data.Text) return notify('pasteError', true)
    await open(
      data.Subscription ? 'subscribe' : 'import',
      freeSource(data.Subscription ? 'Subscription' : 'Manual'),
      data.Text,
    )
  } catch {
    notify('pasteError', true)
  } finally {
    busy.value = false
  }
}
function shortcut(e: KeyboardEvent) {
  if (
    !e.ctrlKey ||
    e.altKey ||
    e.shiftKey ||
    e.code !== 'KeyV' ||
    e.repeat ||
    dialog.value ||
    ![1, 2].includes(page.value)
  )
    return
  if (e.target instanceof HTMLElement && (e.target.isContentEditable || e.target.closest('input,textarea')))
    return
  e.preventDefault()
  paste()
}
const editing = ref<Entry>()
const replaceLink = ref(false)
const connectionFields = ref<ConnectionFields>()
const member = ref(0)
const initialMember = ref('')
const memberChanged = computed(
  () => !!editing.value?.Endpoints && JSON.stringify(editPayload.value) !== initialMember.value,
)
const editIssue = ref('')
const editPayload = computed(() => {
  const item = editing.value
  if (!item || dialog.value !== 'edit') return
  const port = Number(item.Port)
  return {
    ID: item.ID,
    Member: member.value,
    Label: item.Label,
    Host: item.Host,
    Port: replaceLink.value || !Number.isInteger(port) || port < 1 || port > 65535 ? 0 : port,
    Fields: replaceLink.value ? undefined : connectionFields.value,
    Replacement: replaceLink.value ? input.value.trim() : '',
  }
})
watch(
  editPayload,
  (payload, _, cleanup) => {
    editIssue.value = ''
    if (!payload || !api || (!payload.Replacement && !payload.Fields)) return
    let active = true
    const timer = setTimeout(async () => {
      try {
        const code = await api!.ConnectionIssue(payload)
        if (active) editIssue.value = code
      } catch {
        /* Saving runs the native validator again. */
      }
    }, 140)
    cleanup(() => {
      active = false
      clearTimeout(timer)
    })
  },
  { deep: true },
)
async function editConnection(item: Entry, index = 0) {
  if (busy.value || !api) return
  busy.value = true
  try {
    const fields = await api.ConnectionFields(item.ID, index)
    member.value = index
    connectionFields.value = fields
    editing.value = {
      ...item,
      Host: fields.Host ?? item.Host,
      Port: fields.Port ?? item.Port,
    }
    replaceLink.value = !!fields.RawOnly
    input.value = ''
    problem.value = ''
    if (dialog.value !== 'edit') await open('edit')
    initialMember.value = item.Endpoints ? JSON.stringify(editPayload.value) : ''
  } catch (e) {
    notify(errorMessage(e), true)
  } finally {
    busy.value = false
  }
}
function close() {
  if (dialog.value === 'provider') return backToDNS()
  box.value?.close()
  initialMember.value = ''
  editing.value = undefined
  connectionFields.value = undefined
  preview.value = undefined
  includeCustom.value = false
  dialog.value = ''
  problem.value = ''
  input.value = ''
  name.value = ''
  visible.value = false
}
async function open(kind: string, n = '', v = '') {
  createSourceGroup.value = false
  deleteMembers.value = false
  nextMode.value = mode.value
  if (kind === 'lan') {
    singleAddress.value = lan.value.address !== defaultLAN.address
    nextLAN.value = { ...lan.value, address: singleAddress.value ? lan.value.address : '' }
  }
  nextDNS.value = { ...dns.value }
  const plan = kind === 'schedule' ? schedule(n) : undefined
  originalSource.value = kind === 'schedule' ? n : ''
  follow.value = plan?.Follow ?? false
  hours.value = plan?.Hours || ''
  name.value = n
  destination.value =
    kind === 'schedule'
      ? catalogRows.value.find((e) => e.Source === n)?.SourceGroup || ''
      : kind === 'move'
        ? moveItem.value?.Moved
          ? moveItem.value.Group
          : 'inherit'
        : kind === 'import'
          ? currentGroup.value?.ID || ''
          : ''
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
  if (i === 3) editGlobal.value = globalMode.value
  page.value = i
  shownAddress.value = ''
  if (i === 1) filter.value = 'all'

  query.value = ''
}
async function load() {
  if (!api) throw t.value.openApp
  const data = await api.Load()
  edition.value = data.Edition
  version.value = data.Version
  upgradePending.value = data.UpgradePending
  service.value = (await api.NetworkService?.()) ?? ''
  updateCatalog(data)
  lan.value = data.LAN.port ? data.LAN : { ...defaultLAN }
  if (data.DNS) dns.value = data.DNS
  mode.value = data.Mode ?? 'selective'
  advancedMode.value = data.AdvancedMode
  rules.value = data.Rules
  globalRules.value = data.GlobalBypass?.rules ?? []
  russiaDisabled.value = !!data.GlobalBypass?.russiaDisabled
  russiaDomains.value = data.RussiaDomains
  state.value = data.State
  phase.value = data.State === 'waiting' ? ((await api.WaitPhase?.()) ?? '') : ''
  ready.value = true
  powerError.value = undefined
}
const powerError = ref<Message>()
const powering = ref(false)
function wave(i: number, side: number) {
  const sign = side ? -1 : 1
  const offset = (i - 10) * sign
  return (
    'M -10 ' +
    (120 + offset * 8) +
    ' C 150 ' +
    (120 - sign * 150 + offset * 6) +
    ' 204 ' +
    (120 + sign * 165 - offset * 8) +
    ' 465 ' +
    (96 + offset * 2)
  )
}
async function perform(fn: () => Promise<unknown>, msg?: Message) {
  if (busy.value) return
  busy.value = true
  try {
    await fn()
    await load()
    close()
    if (msg) notify(msg)
  } catch (e) {
    const text = errorMessage(e)
    if (dialog.value) {
      problem.value = messageText(text)
      log(text, true)
    } else if (powering.value) {
      powerError.value = text
      log(text, true)
    } else notify(text, true)
    if (api) state.value = await api.Status().catch(() => 'offline' as const)
  } finally {
    busy.value = false
  }
}
async function power() {
  powerError.value = undefined
  const stop = connected.value || waiting.value
  if (!stop) {
    if (!chosen.value) return
    if (service.value && (service.value !== 'installed' || state.value === 'offline'))
      return open('serviceNeed')
    if (state.value === 'offline') return open('offline')
  }
  powering.value = true
  if (detailed.value) log(stop ? 'diagStopping' : 'diagStarting')
  try {
    await perform(() => api!.Control(stop ? 'disconnect' : 'connect'), stop ? 'disconnected' : 'connected')
  } finally {
    powering.value = false
  }
}
function reload() {
  if (connected.value) return open('reload')
  perform(async () => {}, 'reloaded')
}
function catalog(action: string, n: string, v = '') {
  perform(() => api!.Catalog(action, n, v), 'updated')
}
const actions = computed(
  () =>
    ({
      proxy: { value: 'proxy', label: t.value.proxy, icon: Route },
      direct: { value: 'direct', label: t.value.direct, icon: MoveRight },
      block: { value: 'block', label: t.value.block, icon: Ban },
    }) as const,
)
const fields = ref({ processes: '', processBypass: '', domains: '', excludedDomains: '', prefixes: '' })
const groups = computed(() => ruleFields.value.filter(({ key }) => key !== 'excludedDomains' && key !== 'processBypass'))
const editorFields = computed(() => ruleFields.value.filter(({ key }) =>
  key !== 'processBypass' || fields.value.processBypass.trim() || (action.value === 'proxy' && fields.value.processes.trim()),
))
type RuleField = keyof typeof fields.value
function splitConditions(key: RuleField, value: string) {
  if (key === 'processes') return value.split(/[\r\n;]+|(?<=\.exe),\s*/i)
  if (key === 'prefixes') return value.split(/[\s,;]+/)
  // Keep optional spaces after // with the following domain on the same line.
  return value.match(/(?:\/\/[ \t]*)?[^\s,;]+/g) ?? []
}
function enabledDomain(value: string) {
  return !value.trimStart().startsWith('//')
}
function conditions(r: Rule, key: RuleField) {
  if (key === 'domains') return r.domains.filter(enabledDomain)
  if (key === 'processBypass') return r.processBypass?.filter(enabledDomain) ?? []
  if (key === 'excludedDomains') {
    if (!r.domains.some(enabledDomain)) return []
    return r.excludedDomains?.filter(enabledDomain) ?? []
  }
  return r[key]
}
function conditionCount(r: Rule, key: RuleField) {
  const total = r[key]?.length ?? 0
  const count = conditions(r, key).length
  return count === total ? count : `${count}/${total}`
}
function needsFullDNS(value: string) {
  return enabledDomain(value) && !/^(?:equal:|full:|domain:|sub:|\*?\.)/i.test(value)
}
const fullDNS = computed(() => splitConditions('domains', fields.value.domains).some(needsFullDNS))
const action = ref<Action>('proxy')
const keys = new WeakMap<Rule, number>()
let serial = 0
function keyFor(r: Rule) {
  if (!keys.has(r)) keys.set(r, ++serial)
  return keys.get(r)!
}
function move(i: number, d: number) {
  const next = [...shownRules.value]
  const item = next.splice(i, 1)[0]
  next.splice(i + d, 0, item)
  return saveRules(next)
}
function toggleRule(i: number) {
  const next = [...shownRules.value]
  const rule = reactive({ ...next[i] })
  if (rule.disabled) delete rule.disabled
  else rule.disabled = true
  keys.set(rule, keyFor(next[i]))
  next[i] = rule
  return saveRules(next)
}
function confirmRemoval(i: number) {
  index.value = i
  open('removeRule', shownRules.value[i].name || t.value.rule + (i + 1))
}
function edit(i = -1) {
  index.value = i
  const r = shownRules.value[i]
  action.value = editGlobal.value ? 'direct' : r?.action ?? 'proxy'
  ruleConnection.value = r?.connection ?? ''
  for (const { key } of ruleFields.value) fields.value[key] = r?.[key]?.join('\n') || ''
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
  if (r.action === 'proxy' && ruleConnection.value) r.connection = ruleConnection.value
  for (const { key } of ruleFields.value) {
    const unique = new Set<string>()
    const parts = splitConditions(key, fields.value[key])
    for (const raw of parts) {
      const text = raw.trim().replace(/^"(.+)"$/, '$1')
      const id = text.toLowerCase()
      if (!text || unique.has(id)) continue
      unique.add(id)
      const values = (r[key] ??= [])
      values.push(text)
    }
  }
  if (r.processBypass?.some(enabledDomain) && (!r.processes.length || r.action !== 'proxy')) {
    problem.value = t.value.needProxyProcess
    return
  }
  if (r.excludedDomains?.some(enabledDomain) && !r.domains.length) {
    problem.value = t.value.needDomains
    return
  }
  if (!r.processes.length && !r.domains.length && !r.prefixes.length) {
    problem.value = t.value.needCondition
    return
  }
  const next = [...shownRules.value]
  if (next[index.value]?.disabled) r.disabled = true
  next[index.value < 0 ? next.length : index.value] = r
  return saveRules(next)
}
async function saveRules(next: Rules) {
  if (busy.value) return
  if (JSON.stringify(next) === JSON.stringify(shownRules.value)) return close()
  if (editGlobal.value) {
    return perform(() => api!.SetGlobalBypass({ russiaDisabled: russiaDisabled.value, rules: next }), 'saved')
  }
  busy.value = true
  try {
    if (detailed.value) log('diagSaving')
    await api!.Save(next)
    const previous = rules.value
    rules.value = next
    logSummary()
    if (next.length < previous.length) log({ parts: [{ label: 'removedRule', value: index.value + 1 }] })
    else next.forEach((r, i) => {
      if ((!detailed.value || i >= 12) && r !== previous[i]) logRule(r, i + 1)
    })
    close()
    notify('saved')
  } catch (e) {
    const error = errorMessage(e, 'invalid')
    if (dialog.value) {
      problem.value = messageText(error)
      log(error, true)
    } else notify(error, true)
  } finally {
    busy.value = false
  }
}
function submit() {
  const v = input.value.trim(),
    n = name.value.trim()
  switch (dialog.value) {
    case 'zapret':
      return copyZapret()
    case 'installRelease':
      return installRelease(n)
    case 'serviceNeed':
      close()
      go(6)
      return nextTick(() => serviceRow.value?.scrollIntoView({ block: 'center' }))
    case 'serviceSetup':
      return perform(() => api!.SetupNetwork('install'), service.value === 'upgrade' ? 'serviceUpdated' : 'serviceInstalled')
    case 'serviceDelete':
      return perform(() => api!.SetupNetwork('remove'), 'serviceRemoved')
    case 'quitApp':
      close()
      return api!.QuitApp()
    case 'settingsExport':
      return exportSettings()
    case 'settingsImport': {
      const data = preview.value!
      return perform(async () => {
        await api!.ApplySettings(data, applyPrefs.value)
        chooseLanguage(data.language)
        theme(data.dark)
        prefs.value = await api!.Preferences()
      }, 'settingsImported')
    }
    case 'rule':
      return commitRule()
    case 'provider':
      return commitProvider()
    case 'lan': {
      if (!lanChanged.value) return close()
      if (nextLAN.value.enabled && singleAddress.value && nextLAN.value.address === defaultLAN.address) {
        problem.value = t.value.lanSingleRequired
        return
      }
      return perform(() => api!.SetLAN(lanSettings.value), 'lanSaved')
    }
    case 'dns':
      if (!dnsChanged.value) return close()
      return perform(() => api!.SetDNS(nextDNS.value), 'updated')
    case 'mode':
      if (nextMode.value === mode.value) return close()
      return perform(() => api!.SetMode(nextMode.value), 'updated')
    case 'removeRule':
      return saveRules(shownRules.value.filter((_, i) => i !== index.value))
    case 'reload':
      if (detailed.value) log('diagReload')
      return perform(() => api!.Control('reload'), 'restarted')
    case 'edit': {
      const item = editing.value!

      if (replaceLink.value && !v) {
        problem.value = t.value.pasteError
        return
      }
      return perform(async () => {
        await api!.EditConnection(editPayload.value!)
        invalidateMeasurements(item.ID)
        delete exits.value[item.ID]
      }, 'updated')
    }
    case 'import':
      return perform(() => api!.ImportInto(n, v, destination.value), 'updated')
    case 'group':
      return catalog('group', v, n)
    case 'deleteGroup':
      return catalog(deleteMembers.value ? 'purgeGroup' : 'ungroup', v)
    case 'move':
      return catalog('move', n, destination.value)
    case 'subscribe':
    case 'schedule': {
      const edit = dialog.value === 'schedule'
      return perform(
        () =>
          api!.Subscription(
            n,
            v,
            originalSource.value,
            follow.value,
            hours.value || 0,
            !edit && createSourceGroup.value ? '@subscription' : destination.value,
          ),
        edit ? 'scheduleSaved' : 'updated',
      )
    }
    case 'remove':
      return catalog('remove', n)
    default:
      close()
  }
}
async function browse() {
  try {
    const p = await api?.Browse(language.value)
    if (p) fields.value.processes = [fields.value.processes.trim(), p].filter(Boolean).join('\n')
  } catch {
    problem.value = t.value.browseFailed
  }
}
const titles = computed<Record<string, string>>(() => ({
  zapret: t.value.zapretTitle,
  lan: t.value.lanEnable,
  provider: editingDNS.value ? t.value.dnsEdit : t.value.dnsNew,
  dns: t.value.dnsTitle,
  installRelease: t.value.updateInstall + ' v' + name.value,
  serviceNeed: t.value.serviceName,
  serviceSetup: t.value.serviceName,
  serviceDelete: t.value.serviceName,
  quitApp: t.value.quitApp,
  settingsImport: t.value.settingsImport,
  settingsExport: t.value.settingsExport,
  mode: t.value.mode,
  offline: t.value.unavailable,
  remove: t.value.removeQuestion,
  group: input.value ? t.value.renameGroup : t.value.createGroup,
  deleteGroup: t.value.deleteGroup,
  move: t.value.groupMove,
  edit: t.value.editConnection,
  schedule: t.value.scheduleTitle,
  subscribe: t.value.newSubscription,
  import: t.value.addConnection,
  removeRule: t.value.removeRule,
  reload: t.value.reloadQuestion,
}))
const labels = computed<Record<string, string>>(() => ({
  zapret: zapretInfoOnly.value ? t.value.ok :
    zapretDialog.value?.Issue === 'missing' ? t.value.zapretCopy : t.value.zapretCopyCondition,
  lan: t.value.apply,
  remove: t.value.remove,
  group: t.value.save,
  move: t.value.save,
  deleteGroup: t.value.remove,
  edit: t.value.save,
  schedule: t.value.save,
  subscribe: t.value.add,
  import: t.value.importLinks,
  removeRule: t.value.remove,
  provider: t.value.done,
  dns: t.value.apply,
  installRelease: t.value.updateRestart,
  serviceNeed: t.value.serviceGo,
  serviceSetup: setupLabel.value,
  serviceDelete: t.value.serviceRemove,
  quitApp: t.value.quitApp,
  settingsImport: t.value.apply,
  settingsExport: t.value.save,
  mode: t.value.apply,
  reload: t.value.restart,
}))
let checking = false
const windowControls = computed(() => [
  { action: 'WindowMinimise', label: t.value.minimize, icon: Minus, size: 17 },
  { action: 'WindowToggleMaximise', label: t.value.maximize, icon: Square, size: 13 },
  { action: 'Quit', label: t.value.close, icon: X, size: 18 },
] as const)
type WindowAction = (typeof windowControls.value)[number]['action']
const hoveredControl = ref<WindowAction>()
function resetWindowHover() {
  hoveredControl.value = undefined
}
function controlWindow(action: WindowAction) {
  resetWindowHover()
  frame?.[action]()
}
let stopTray: (() => void) | undefined
let stopRecovery: (() => void) | undefined
let stopReleases: (() => void) | undefined
onMounted(async () => {
  stopRecovery = frame?.EventsOn?.('network-recovery', ({ Kind, Failure }) => {
    if (!detailed.value) return
    if (Kind === 'lost') return log('diagUplinkLost', true)
    log({ parts: [Kind === 'reload' ? 'diagNetworkReload' : 'diagReconnect', Failure ? 'diagFailed' : 'diagOK'] }, !!Failure)
    if (Failure && isKnownError(Failure)) log({ error: Failure }, true)
  })
  stopReleases = frame?.EventsOn?.('release-checked', (info) => {
    if (!checkingRelease.value) release.value = info
  })
  stopTray = frame?.EventsOn?.('tray-change', (error) => {
    if (error) notify({ error }, true)
    void refreshStatus()
  })
  window.addEventListener('keydown', shortcut)
  window.addEventListener('blur', resetWindowHover)
  document.addEventListener('visibilitychange', resetWindowHover)
  try {
    await api?.SetLanguage(language.value)
    prefs.value = await api?.Preferences()
    await load()
    log('started')
    if (upgradePending.value && service.value === 'upgrade') {
      go(6)
      notify('updateServicePending', true)
    }
    if (edition.value === 'Portable') void checkRelease(false)
  } catch (e) {
    notify(errorMessage(e), true)
  }
  window.addEventListener('focus', refreshStatus)
  let idleTicks = 0
  tick = window.setInterval(() => {
    if (waiting.value || ++idleTicks >= 8) {
      idleTicks = 0
      void refreshStatus()
    }
  }, 500)
})
async function refreshStatus() {
  if (checking || busy.value || !ready.value || !api) return
  if (!waiting.value && !document.hidden) void refreshZapret()
  checking = true
  try {
    const next = await api.Status()
    const nextPhase = next === 'waiting' ? ((await api.WaitPhase?.()) ?? '') : ''
    if (busy.value) return
    phase.value = nextPhase
    if (next !== state.value) {
      state.value = next
      powerError.value = undefined
      log(
        next === 'waiting'
          ? 'waiting'
          : next === 'offline'
            ? 'lost'
            : next === 'connected'
              ? 'connected'
              : 'disconnected',
      )
    }
    if (service.value) service.value = (await api.NetworkService?.()) ?? ''
    if (!busy.value && revision.value !== (await api.Revision())) {
      const previous = revision.value
      const data = await api.Load()
      if (!busy.value && previous === revision.value) {
        updateCatalog(data)
        const wasMode = mode.value
        mode.value = data.Mode
        advancedMode.value = data.AdvancedMode
        if (dialog.value === 'mode' && nextMode.value === wasMode) nextMode.value = data.Mode
      }
    }
  } catch {
    state.value = 'offline'
  } finally {
    checking = false
  }
}
onUnmounted(() => {
  stopRecovery?.()
  stopTray?.()
  stopReleases?.()
  window.removeEventListener('keydown', shortcut)
  window.removeEventListener('blur', resetWindowHover)
  document.removeEventListener('visibilitychange', resetWindowHover)
  window.removeEventListener('focus', refreshStatus)
  stopChecks()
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
            :aria-label="i ? t.darkTheme : t.lightTheme"
            @click="theme(!!i)"
          >
            <component :is="icon" :size="17" />
          </button>
        </div>
        <small class="edition"
          ><span>{{ edition }}</span
          >v{{ version }}</small
        >
      </div>
    </aside>
    <main>
      <header class="drag" @dblclick.self="frame?.WindowToggleMaximise()">
        <h1>{{ nav[page].name }}</h1>
        <button
          v-if="availableVersion"
          class="icon update-ready"
          data-header-update
          :data-tip="updateLabel"
          :aria-label="updateLabel"
          :disabled="busy || checkingRelease || !!job || powering"
          @click="open('installRelease', availableVersion)"
        >
          <CircleArrowDown :size="21" />
        </button>
        <button
          class="icon"
          :data-tip="connected ? t.reloadActive : t.reloadIdle"
          aria-label="Reload"
          @click="reload"
          :disabled="busy"
        >
          <LoaderCircle v-if="busy" class="spin" :size="18" /><ListRestart v-else :size="21" />
        </button>
        <i></i>
        <button
          v-for="control in windowControls"
          :key="control.action"
          class="icon window-control"
          :class="{ quit: control.action === 'Quit', hovered: hoveredControl === control.action }"
          :aria-label="control.label"
          @pointermove="hoveredControl = control.action"
          @pointerleave="resetWindowHover"
          @pointercancel="resetWindowHover"
          @click="controlWindow(control.action)"
        >
          <component :is="control.icon" :size="control.size" />
        </button>
      </header>
      <section class="overview" v-show="page === 0">
        <div
          class="hero"
          :class="{
            active: connected,
            global: connected && globalMode,
            pending: powering || waiting,
          }"
        >
          <svg class="waves" viewBox="0 0 1000 240" preserveAspectRatio="none" aria-hidden="true">
            <g v-for="side in [0, 1]" :key="side" :transform="side ? 'translate(1000 0) scale(-1 1)' : ''">
              <path v-for="i in 19" :key="i" :d="wave(i, side)" :opacity="0.13 + (i % 5) * 0.045" />
              <path
                v-for="i in [4, 10, 16]"
                :key="'light' + i"
                class="beam"
                pathLength="100"
                :d="wave(i, side)"
                :style="{ animationDelay: -(i + side * 3) * 0.32 + 's' }"
              />
            </g>
          </svg>
          <button
            class="power"
            :class="{ online: connected }"
            :aria-label="waiting ? t.cancelConnect : connected ? t.disconnect : t.connect"
            @click="power"
            :disabled="busy || !ready || (!chosen && !connected && !waiting)"
          >
            <LoaderCircle v-if="powering || waiting" class="spin" /><Power v-else />
          </button>
          <div class="hero-status" aria-live="polite">
            <h2>
              {{
                !ready
                  ? t.noData
                  : powering
                    ? connected || waiting
                      ? t.disconnecting
                      : t.connecting
                    : waiting
                      ? waitTitle
                      : connected
                        ? t.connected
                        : t.disconnected
              }}
            </h2>
            <p v-if="powerError" class="bad">{{ messageText(powerError) }}</p>
            <button v-else-if="zapret?.Issue && !waiting && !powering" class="zapret-warning"
              :class="{ bad: zapret.Issue !== 'saved' }" :disabled="busy" @click="showZapret">
              <template v-if="zapret.Issue === 'saved'"><Info :size="16" />{{ t.zapretServiceInfo }}</template>
              <template v-else><AlertTriangle :size="16" />{{ t.zapretAction }}</template>
              <ChevronRight :size="15" />
            </button>
            <p v-else>
              {{
                !ready
                  ? t.retry
                  : waiting
                    ? waitMessage
                    : connected
                      ? globalMode
                        ? t.globalRouted
                        : t.routed
                      : !chosen
                        ? t.notSelected
                        : state === 'offline'
                          ? service === 'missing'
                            ? t.serviceMissing
                            : t.offline
                          : t.bypass
              }}
            </p>
          </div>
        </div>
        <div class="selectors">
          <button class="panel" @click="go(1)" :disabled="busy">
            <span class="tile" v-if="!chosen"><Cable /></span>
            <img v-else-if="country(chosen)" class="country-flag" :alt="''" :src="country(chosen)?.flag" />
            <span class="tile" v-else><Globe2 /></span>
            <div class="cut">
              <template v-if="chosen">
                <b>{{ country(chosen)?.[language] ?? t.connection }}</b>
                <small :data-tip="title(chosen)"
                  >{{ title(chosen) }} · {{ protocol(chosen)
                  }}{{ chosen.Issue === 'noFragment' ? ' · ' + t.noFragment : '' }}</small
                >
              </template>
              <template v-else
                ><small>{{ t.connection }}</small
                ><b>{{ t.choose }}</b></template
              >
            </div>
            <ChevronRight class="push" :size="19" />
          </button>
          <button class="panel" data-routing @click="open('mode')" :disabled="busy || !ready">
            <span class="tile mint"><Globe2 v-if="globalMode" /><Split v-else /></span>
            <div>
              <small>{{ t.mode }}</small
              ><b>{{ t[mode] }}</b>
            </div>
            <ChevronDown class="push" :size="19" />
          </button>
        </div>
        <div class="lower">
          <Traffic :connected="connected" @sample="logSample" />
          <section class="panel summary">
            <div class="row">
              <h3>{{ t.rules }}</h3>
              <button class="icon push" :aria-label="t.allRules" @click="go(3)">
                <ArrowUpRight :size="19" />
              </button>
            </div>
            <button v-for="(g, i) in groups" :key="g.key" @click="go(3)">
              <span class="tile" :class="'g' + i"><component :is="g.icon" :size="19" /></span>{{ g.name
              }}<b class="push">{{
                new Set(activeRules.flatMap((r) => conditions(r, g.key).map((x) => x.toLowerCase()))).size
              }}</b>
            </button>
          </section>
        </div>
      </section>
      <section :key="page" class="view" v-if="page === 1 || page === 2">
        <div class="row toolbar" :class="{ connectionsBar: page === 1 }">
          <label class="search" v-if="page === 1"
            ><Search :size="18" /><input v-model="query" :placeholder="t.searchShort" :aria-label="t.search"
          /></label>
          <h3 v-else>{{ t.sources }}</h3>
          <template v-if="page === 1">
            <button
              class="icon"
              data-sort
              :aria-pressed="sorted"
              :aria-label="sorted ? t.sortDefault : t.sortFast"
              :data-tip="sorted ? t.sortDefault : t.sortFast"
              @click="sorted = !sorted"
            >
              <ArrowDownWideNarrow :size="18" />
            </button>
            <div class="row test-controls">
              <Choice
                class="test-method"
                :label="t.checkMode"
                :options="testOptions"
                :model-value="testMode"
                :disabled="!!job"
                @update:model-value="testMode = $event === 'tcp' ? 'tcp' : 'https'"
              />
              <button
                type="button"
                class="secondary"
                data-check
                :disabled="busy || (job ? job.stop : !list.some(canMeasure))"
                :data-tip="job ? t.cancelChecks : testMode === 'https' ? t.checkVisible : t.checkVisibleTCP"
                :aria-label="job ? t.cancelChecks : t.checkAll"
                @click="job ? stopChecks() : measure(list)"
              >
                <template v-if="job"><SquareStop :size="16" />{{ job.done }} / {{ job.total }}</template>
                <template v-else><Timer :size="16" />{{ t.checkAll }}</template>
              </button>
            </div>
          </template>
          <button
            v-else
            class="secondary push"
            data-refresh-all
            :disabled="!ready || busy || !sources.length"
            :aria-busy="!!refreshProgress"
            @click="refreshSource()"
          >
            <RefreshCw :class="{ spin: !!refreshProgress }" :size="16" />
            {{ refreshProgress || t.refreshAll }}
          </button>
          <button
            class="icon"
            :class="{ push: page === 1 }"
            data-paste
            :aria-label="t.paste"
            :data-tip="t.paste"
            :disabled="!ready || busy"
            @click="paste"
          >
            <ClipboardPaste :size="19" />
          </button>
          <button
            class="primary"
            :disabled="!ready || busy"
            @click="open(page === 1 ? 'import' : 'subscribe')"
          >
            <Plus :size="18" />{{ page === 1 ? t.addConnection : t.addSubscription }}
          </button>
        </div>
        <div class="row group-tools" v-if="page === 1">
          <Choice
            class="group-choice"
            :label="t.groupFilter"
            :options="filterOptions"
            :model-value="filter"
            :disabled="busy"
            @update:model-value="filter = String($event)"
          />
          <button class="secondary" data-group-create :disabled="busy" @click="open('group')">
            <FolderPlus :size="17" />{{ t.createGroup }}
          </button>
          <template v-if="currentGroup">
            <button
              class="link push cut"
              data-last
              v-if="remembered"
              :disabled="busy || waiting"
              @click="selectConnection(remembered)"
            >
              <span class="cut">{{ t.lastGroup.replace('{name}', title(remembered)) }}</span>
            </button>
          </template>
        </div>
        <div class="scroll" :class="page === 1 && folders.length && sections.length ? 'group-list' : 'panel'">
          <div v-if="page === 1 ? !sections.length : !sources.length" class="empty">
            <span class="tile"><Cable v-if="page === 1" /><Layers3 v-else /></span>
            <h3>
              {{
                query
                  ? t.noResults
                  : page === 1 && filter !== 'all'
                    ? t.emptyGroup
                    : page === 1
                      ? t.noConnections
                      : t.noSubscriptions
              }}
            </h3>
            <p>
              {{
                query
                  ? t.changeSearch
                  : page === 1 && filter !== 'all'
                    ? t.emptyGroupHint
                    : page === 1
                      ? t.importHint
                      : t.subscribeHint
              }}
            </p>
            <button class="link" v-if="page === 1 && !query && filter === 'all'" @click="go(2)">
              {{ t.toSubscriptions }}<ArrowRight :size="16" />
            </button>
          </div>
          <template v-else-if="page === 1">
            <div
              v-for="section in sections"
              :key="section.ID"
              :class="{
                'connection-group': folders.length,
                'group-expanded': section.expanded,
              }"
            >
              <div class="row group-heading" v-if="folders.length">
                <button
                  class="fold"
                  :aria-expanded="section.expanded"
                  :data-fold="section.ID"
                  :disabled="!!query"
                  @click="fold(section.ID)"
                >
                  <ChevronRight :size="17" /><span class="cut">{{ section.Name }}</span
                  ><small>{{ section.rows.length }}</small>
                </button>
                <template v-if="section.ID">
                  <button
                    class="icon"
                    data-rename-group
                    :aria-label="t.renameGroup"
                    :data-tip="t.renameGroup"
                    :disabled="busy"
                    @click="open('group', section.Name, section.ID)"
                  >
                    <Pencil :size="16" />
                  </button>
                  <button
                    class="icon"
                    data-remove-group
                    :aria-label="t.deleteGroup"
                    :data-tip="t.deleteGroup"
                    :disabled="busy"
                    @click="open('deleteGroup', section.Name, section.ID)"
                  >
                    <Trash2 :size="16" />
                  </button>
                </template>
              </div>
              <Transition name="expand"
                ><div v-if="section.expanded" class="expand-grid">
                  <div class="expand-content">
                    <div class="item server" v-for="s in section.rows" :key="s.ID" :data-entry="s.ID">
                      <img
                        v-if="country(s)"
                        class="country-flag"
                        alt=""
                        :src="country(s)?.flag"
                        :data-country="country(s)?.code"
                        :data-tip="
                          !leadingFlag(s.Label) && exitCountry(exits[s.ID]) ? t.countryExit : t.countryLabel
                        "
                      />
                      <span v-else class="tile" data-unknown><Globe2 :size="20" /></span>
                      <div class="cut">
                        <b :data-tip="title(s)">{{ title(s) }}</b>
                        <small
                          ><template v-if="country(s)"
                            ><span>{{ country(s)?.[language] }}</span> · </template
                          >{{ protocol(s) }} · {{ s.Source }}</small
                        >
                        <small
                          class="profile-issue"
                          :class="{ compatible: s.Issue === 'noFragment' }"
                          v-if="s.Unsupported || s.Issue === 'noFragment'"
                          :data-tip="issue(s)"
                          >{{ issue(s) }}</small
                        >
                        <Transition name="expand"
                          ><div v-if="shownAddress === s.ID" class="expand-grid">
                            <div class="expand-content">
                              <template v-if="s.Endpoints?.length">
                                <small class="endpoint" v-for="(node, i) in s.Endpoints" :key="i"
                                  >{{ i + 1 }} · {{ protocol(node) }} · {{ address(node)
                                  }}<span v-if="timings[s.ID]?.Members?.[i] != null" class="member-ms">
                                    · {{ latencyText(timings[s.ID].Members?.[i] ?? 0) }}</span
                                  ></small
                                >
                              </template>
                              <small v-else class="endpoint">{{ address(s) }}</small>
                            </div>
                          </div></Transition
                        >
                      </div>
                      <template v-if="!s.Unsupported"
                        ><button
                          class="icon"
                          data-address
                          :aria-pressed="shownAddress === s.ID"
                          :aria-label="shownAddress === s.ID ? t.hideAddress : t.showAddress"
                          :data-tip="shownAddress === s.ID ? t.hideAddress : t.showAddress"
                          @click="shownAddress = shownAddress === s.ID ? '' : s.ID"
                        >
                          <EyeOff v-if="shownAddress === s.ID" :size="17" /><Eye v-else :size="17" />
                        </button>
                        <button
                          class="timing"
                          :data-tip="
                            s.Endpoints
                              ? timings[s.ID]?.Partial
                                ? t.poolQuick
                                : t.poolCheck
                              : testMode === 'https'
                                ? t.proxyCheck
                                : t.latency
                          "
                          :aria-label="
                            testMode === 'https' ? t.proxyCheck : canMeasure(s) ? t.latency : t.noTCP
                          "
                          :disabled="busy || !!job || !canMeasure(s)"
                          @click="measure([s], true)"
                        >
                          <LoaderCircle v-if="pending.includes(s.ID)" class="spin" :size="16" />
                          <span v-else-if="!canMeasure(s)">—</span
                          ><template v-else-if="timings[s.ID]">{{ timingText(timings[s.ID]) }}</template>
                          <Timer v-else :size="17" />
                        </button>
                      </template>
                      <button
                        class="icon"
                        data-edit
                        :aria-label="t.editConnection"
                        :data-tip="t.editConnection"
                        :disabled="busy || !!job || (waiting && (s.Selected || usesRuleConnection(s.ID)))"
                        @click="editConnection(s)"
                      >
                        <Pencil :size="17" />
                      </button>
                      <button
                        v-if="folders.length || s.Moved"
                        class="icon"
                        data-move
                        :aria-label="t.groupMove"
                        :data-tip="t.groupMove"
                        :disabled="busy"
                        @click="open('move', s.ID)"
                      >
                        <Folder :size="17" />
                      </button>
                      <span v-if="s.Unsupported" :data-tip="issue(s)"
                        ><button disabled data-select class="secondary unsupported">
                          {{ t.unsupported }}
                        </button></span
                      ><button
                        v-else
                        class="push"
                        data-select
                        :class="s.Selected ? 'link' : 'secondary'"
                        :disabled="busy || waiting || (connected && s.Selected)"
                        @click="selectConnection(s)"
                        :data-tip="connected ? t.switchHint : s.Selected ? t.deselect : t.use"
                      >
                        <Check v-if="s.Selected" :size="16" />{{
                          s.Selected ? t.selected : connected ? t.switchNow : t.select
                        }}
                      </button>
                      <button
                        v-if="!s.Subscription"
                        class="icon"
                        :data-tip="t.removeSource"
                        :aria-label="t.removeSource"
                        :disabled="busy"
                        @click="open('remove', s.Source)"
                      >
                        <Trash2 :size="17" />
                      </button>
                    </div>
                  </div></div
              ></Transition></div></template
          ><template v-else
            ><div v-for="s in sources" :key="s" class="item subscription-row">
              <span class="tile mint"><Link :size="20" /></span>
              <div class="cut">
                <b>{{ s }}</b
                ><small
                  >{{ t.sourceCount }} {{ count(s) }} · {{ frequency(s) }} ·
                  {{
                    folder(catalogRows.find((e) => e.Source === s)?.SourceGroup || '')?.Name || t.noGroup
                  }}</small
                >
                <SubscriptionUsage v-if="schedule(s)" :plan="schedule(s)!" />
                <small class="bad" v-if="refreshErrors.has(s)">{{
                  messageText(refreshErrors.get(s)!)
                }}</small>
                <small v-else-if="schedule(s)?.RetryAfter && (schedule(s)?.Follow || schedule(s)?.Hours)">{{
                  scheduleError(s)
                }}</small>
              </div>
              <button
                class="icon push"
                :data-tip="t.editSchedule"
                :aria-label="t.editSchedule"
                data-schedule
                :disabled="busy"
                @click="open('schedule', s)"
              >
                <Pencil :size="17" />
              </button>
              <button
                class="secondary"
                data-refresh
                :aria-busy="refreshing === s"
                :disabled="busy"
                @click="refreshSource(s)"
              >
                <RefreshCw :class="{ spin: refreshing === s }" :size="16" />{{
                  refreshing === s ? t.refreshing : t.refresh
                }}
              </button>
              <button
                class="icon"
                :data-tip="t.removeSource"
                :aria-label="t.removeSource"
                :disabled="busy"
                @click="open('remove', s)"
              >
                <Trash2 :size="17" />
              </button>
            </div>
          </template>
        </div>
        <small v-if="page === 2 && sources.length">{{ t.scheduleIdle }}</small>
        <small v-if="page === 1 && (connected || waiting)">{{ t.switchHint }}</small>
      </section>
      <section class="view rules" v-if="page === 3">
        <div class="row toolbar">
          <div>
            <div class="tabs">
              <button :disabled="busy" :class="{ selected: !editGlobal }" @click="editGlobal = false">{{ t.selective }}</button>
              <button :disabled="busy" :class="{ selected: editGlobal }" @click="editGlobal = true">{{ t.globalRules }}</button>
            </div>
            <small v-if="!editGlobal">{{ globalMode ? t.rulesInactive : t.orderHint }}</small>
          </div>
          <button class="primary push" :disabled="!ready || busy" @click="edit()">
            <Plus :size="18" />{{ t.addRule }}
          </button>
        </div>
        <div class="scroll panel">
          <template v-if="editGlobal">
            <small class="global-hint">{{ t.globalRuleHint }}</small>
            <div class="item rule" data-russia :class="{ inactive: russiaDisabled }">
              <span class="position"><Globe2 :size="18" /></span>
              <div class="ruleName">
                <b>{{ t.russia }} · {{ t.builtIn }}</b>
                <small>{{ russiaDomains.join(', ') }}</small>
              </div>
              <span class="badge direct"><MoveRight :size="15" />{{ t.direct }}</span>
              <button class="pref-switch" role="switch" :aria-label="t.russia" :aria-checked="!russiaDisabled"
                :disabled="busy" @click="toggleRussia"></button>
            </div>
          </template>
          <div v-else-if="!rules.length" class="empty">
            <span class="tile"><Split /></span>
            <h3>{{ t.noRules }}</h3>
            <p>{{ t.combine }}</p>
          </div>
          <TransitionGroup name="reorder" tag="div">
            <div class="item rule" v-for="(r, i) in shownRules" :key="keyFor(r)" :class="{ inactive: r.disabled }">
              <span class="position">{{ i + 1 }}</span>
              <button class="ruleName" @click="edit(i)" :disabled="busy">
                <b class="cut">{{ r.name || t.rule + (i + 1) }}</b>
                <small
                  v-if="advancedMode && r.connection"
                  class="rule-target"
                  :class="{ bad: !ruleConnections.has(r.connection) }"
                  :data-tip="ruleConnections.get(r.connection)?.label ?? t.missingConnection"
                >
                  <img
                    v-if="ruleConnections.get(r.connection)?.flag"
                    class="country-flag"
                    alt=""
                    :src="ruleConnections.get(r.connection)?.flag"
                  />
                  <Globe2 v-else-if="ruleConnections.has(r.connection)" :size="14" />
                  <span class="cut">{{ ruleConnections.get(r.connection)?.label ?? t.missingConnection }}</span>
                </small>
                <span class="filters">
                  <template v-for="g in ruleFields" :key="g.key">
                    <small v-if="r[g.key]?.length" :data-tip="r[g.key]?.slice(0, 8).join(' · ')"
                      ><component :is="g.icon" :size="14" />{{ g.name }} · {{ conditionCount(r, g.key) }}</small
                    >
                  </template>
                </span>
              </button>
              <span class="badge" :class="r.action"
                ><component :is="actions[r.action].icon" :size="15" />{{ actions[r.action].label }}</span
              >
              <button
                class="pref-switch"
                role="switch"
                :aria-label="r.name || t.rule + (i + 1)"
                :aria-checked="!r.disabled"
                :data-tip="r.disabled ? t.enableRule : t.disableRule"
                :disabled="busy"
                @click="toggleRule(i)"
              ></button>
              <div class="tools">
                <button
                  v-for="d in [-1, 1]"
                  :key="d"
                  class="icon"
                  :disabled="busy || !shownRules[i + d]"
                  :data-tip="d === -1 ? t.up : t.down"
                  :aria-label="d === -1 ? t.up : t.down"
                  @click="move(i, d)"
                >
                  <component :is="d === -1 ? ArrowUp : ArrowDown" :size="16" />
                </button>
                <button
                  class="icon"
                  :data-tip="t.edit"
                  :aria-label="t.edit"
                  :disabled="busy"
                  @click="edit(i)"
                >
                  <Pencil :size="16" />
                </button>
                <button
                  class="icon"
                  :data-tip="t.remove"
                  :aria-label="t.remove"
                  :disabled="busy"
                  @click="confirmRemoval(i)"
                >
                  <Trash2 :size="16" />
                </button>
              </div>
            </div>
          </TransitionGroup>
        </div>
        <small data-rule-notice>{{ editGlobal === globalMode ? t.interrupt : editGlobal ? t.inactiveGlobal : t.interruptSelective }}</small>
      </section>

      <section class="view" v-if="page === 4">
        <div class="row">
          <h3>{{ t.since }}</h3>
          <button class="secondary push" @click="logSummary">{{ t.logSummary }}</button>
          <button v-if="detailed" class="secondary" :aria-label="t.copyReport" :data-tip="t.copyReport" :disabled="!logs.length || diagnosing" @click="copyReport">
            <Copy :size="18" />
          </button>
          <button class="secondary" @click="invalidateDiagnostics(true); logs = []">
            {{ t.clear }}
          </button>
        </div>
        <div class="row journal-tools">
          <button class="pref-switch" role="switch" :aria-label="t.verboseLog" :aria-checked="detailed" @click="toggleDetails"></button>
          <div>
            <b>{{ t.verboseLog }}</b>
            <small v-if="detailed">{{ connected ? t.diagHint : t.diagConnect }}</small>
          </div>
          <button v-if="detailed" class="secondary push" :disabled="!connected || diagnosing || busy || !!job" @click="diagnose">
            {{ diagnosing ? t.testBusy : t.diagRun }}
          </button>
        </div>
        <div class="scroll panel journal-list">
          <div v-if="!logs.length" class="empty"><ScrollText />{{ t.emptyLog }}</div>
          <div v-for="(l, i) in logs" :key="i" class="item">
            <small>{{ l.time.toLocaleTimeString(language) }}</small
            ><AlertTriangle v-if="l.bad" class="bad" :size="17" /><CheckCircle2
              v-else
              class="ok"
              :size="17"
            />{{ messageText(l.message) }}
          </div>
        </div>
      </section>
      <SiteTests v-show="page === 5" :session="[state, mode, chosen?.ID, revision].join('|')" @tested="logSite" />
      <section class="view scroll preferences" v-if="page === 6">
        <div class="panel">
          <div class="item">
            <Sun /><b>{{ t.theme }}</b>
            <div class="tabs push">
              <button :class="{ selected: !dark }" @click="theme(false)">
                {{ t.light }}</button
              ><button :class="{ selected: dark }" @click="theme(true)">
                {{ t.dark }}
              </button>
            </div>
          </div>
          <div class="item">
            <Languages /><b>{{ t.language }}</b>
            <div class="tabs push">
              <button
                lang="ru"
                :aria-pressed="language === 'ru'"
                :class="{ selected: language === 'ru' }"
                @click="chooseLanguage('ru')"
              >
                Русский
              </button>
              <button
                lang="en"
                :aria-pressed="language === 'en'"
                :class="{ selected: language === 'en' }"
                @click="chooseLanguage('en')"
              >
                English
              </button>
            </div>
          </div>
          <div class="item">
            <Waves /><b>{{ t.animations }}</b>
            <div class="tabs push" role="group" :aria-label="t.animations">
              <button
                v-for="option in motionModes"
                :key="option"
                :data-motion="option"
                :aria-pressed="motionMode === option"
                :class="{ selected: motionMode === option }"
                @click="motionMode = option"
              >
                {{ { system: t.motionSystem, on: t.motionOn, off: t.motionOff }[option] }}
              </button>
            </div>
          </div>
          <div class="item">
            <SlidersVertical />
            <div>
              <b>{{ t.advancedMode }}</b><small>{{ t.advancedModeHint }}</small>
              <small v-if="connected && selectiveTargets.size">{{ t.interrupt }}</small>
            </div>
            <button
              class="pref-switch push"
              role="switch"
              data-setting="AdvancedMode"
              :disabled="!ready || busy"
              :aria-label="t.advancedMode"
              :aria-checked="advancedMode"
              @click="perform(() => api!.SetAdvancedMode(!advancedMode))"
            ></button>
          </div>
          <button
            type="button"
            class="item dns-open"
            data-dns
            :disabled="!ready || busy"
            @click="open('dns')"
          >
            <Globe2 />
            <div>
              <b>DNS</b><small>{{ t.dnsHint }}</small>
            </div>
            <b class="push"
              >{{ dns.provider ? providerName(dns) + ' · ' : '' }}{{ protocols[dns.protocol] }}</b
            >
            <ChevronRight :size="18" />
          </button>
          <button type="button" class="item dns-open" data-lan :disabled="!ready || busy" @click="open('lan')">
            <Cable />
            <div>
              <b>{{ t.lanEnable }}</b><small>{{ t.lanHint }}</small>
            </div>
            <b class="push" v-if="lan.enabled">
              {{ lan.address === defaultLAN.address ? t.editPort + ' ' + lan.port : lan.address + ':' + lan.port }}
            </b>
            <b class="push" v-else>{{ t.fileOff }}</b>
            <ChevronRight :size="18" />
          </button>
          <div v-for="option in options" :key="option.key" class="item">
            <component :is="option.icon" />
            <div>
              <b>{{ t[option.key] }}</b
              ><small>{{ t[`${option.key}Hint` as const] }}</small>
            </div>
            <button
              class="pref-switch push"
              role="switch"
              :data-setting="option.key"
              :aria-label="t[option.key]"
              :aria-checked="prefs?.[option.key] ?? false"
              :disabled="!prefs || savingPref"
              @click="togglePref(option.key)"
            ></button>
          </div>
          <div class="item">
            <SlidersHorizontal />
            <div>
              <b>{{ t.transfer }}</b
              ><small>{{ t.transferHint }}</small>
            </div>
            <div class="row push transfer-actions">
              <button
                class="secondary"
                data-settings-export
                :disabled="!ready || busy || savingPref"
                @click="open('settingsExport')"
              >
                <FileDown :size="16" />{{ t.exportAction }}
              </button>
              <button
                class="secondary"
                data-settings-import
                :disabled="!ready || busy || savingPref"
                @click="openSettings"
              >
                <FileUp :size="16" />{{ t.importAction }}
              </button>
            </div>
          </div>
          <div v-if="service" class="item" ref="serviceRow" data-service>
            <Network />
            <div>
              <b>{{ t.serviceName }}</b
              ><small>{{ serviceText }}</small>
            </div>
            <button
              v-if="service !== 'conflict'"
              type="button"
              class="secondary push"
              data-setup
              :disabled="busy || waiting || connected"
              @click="open(service === 'installed' ? 'serviceDelete' : 'serviceSetup')"
            >
              <PackagePlus v-if="service !== 'installed'" :size="17" /><PackageMinus v-else :size="17" />{{
                service === 'installed' ? t.serviceRemove : setupLabel
              }}
            </button>
          </div>
          <div class="item" v-else>
            <Network />
            <div>
              <b>{{ t.client }}</b
              ><small>{{ edition === 'Lab' ? t.labOnly : t.installedHint }}</small>
            </div>
            <b class="push">{{
              waiting ? waitTitle : state === 'offline' ? t.notAvailable : connected ? t.online : t.ready
            }}</b>
          </div>
          <div class="item" v-if="edition === 'Portable'" data-app-update>
            <RefreshCw :class="{ spin: checkingRelease }" />
            <div>
              <b>{{ t.updateTitle }} · v{{ version }}</b
              ><small aria-live="polite">{{ updateHint }}</small>
            </div>
            <div class="row push">
              <button
                type="button"
                class="secondary"
                data-check-update
                :disabled="busy || checkingRelease"
                @click="checkRelease(true)"
              >
                {{ t.updateCheck }}
              </button>
              <button
                v-if="availableVersion"
                class="primary"
                data-install-update
                :disabled="busy || checkingRelease || !!job || powering"
                @click="open('installRelease', availableVersion)"
              >
                <FileDown :size="16" />{{ t.updateInstall }}
              </button>
            </div>
          </div>
          <div class="item">
            <ShieldCheck />
            <div>
              <b>{{ t.localStorage }}</b
              ><small>{{ service ? t.storagePortable : t.storageHint }}</small>
            </div>
          </div>
        </div>
        <button class="exit-link" data-exit :disabled="busy" @click="open('quitApp')">
          <LogOut :size="16" />{{ t.quitApp }}
        </button>
      </section>
    </main>
    <dialog
      :class="{ editor: dialog === 'rule' || dialog === 'edit' }"
      ref="box"
      @cancel.prevent="!busy && close()"
    >
      <form v-smooth-dialog @submit.prevent="submit">
        <div class="row">
          <h3>
            {{ dialog === 'rule' ? (index < 0 ? t.newRule : t.editRule) : titles[dialog] }}
          </h3>
          <button class="icon push" type="button" :aria-label="t.closeDialog" :disabled="busy" @click="close">
            <X :size="19" />
          </button>
        </div>
        <template v-if="['import', 'subscribe', 'schedule'].includes(dialog)">
          <label
            >{{ dialog === 'import' ? t.sourceName : t.subscriptionName
            }}<input
              v-model.trim="name"
              data-source-name
              required
              maxlength="64"
              :pattern="dialog === 'import' ? '[a-zA-Z0-9_\\-]+' : undefined"
              placeholder="MyConnections"
              autocomplete="off"
          /></label>
          <small v-if="dialog === 'import'">{{ t.sourceHint }}</small>
        </template>
        <template v-if="dialog === 'schedule'">
          <label>
            {{ t.subscriptionURL }}
            <SecretInput
              :id="originalSource"
              field="SubscriptionURL"
              saved
              v-model="input"
              data-subscription-url
            />
          </label>
          <small>{{ t.subscriptionURLHint }}</small>
        </template>
        <template v-else-if="dialog === 'import' || dialog === 'subscribe'">
          <label
            >{{ dialog === 'import' ? t.links : t.subscriptionURL }}
            <textarea
              v-model="input"
              :class="{ secret: !visible }"
              :rows="dialog === 'import' ? 4 : 2"
              autocomplete="off"
              spellcheck="false"
              required
              :placeholder="dialog === 'import' ? t.onePerLine : 'https://…'"
            ></textarea>
          </label>
          <button class="link" type="button" @click="visible = !visible">
            <component :is="visible ? EyeOff : Eye" :size="16" />{{ visible ? t.hide : t.show }}
          </button>
        </template>
        <div v-if="['import', 'subscribe', 'schedule', 'move'].includes(dialog)" class="group-destination">
          <label v-if="dialog === 'subscribe'" class="row follow auto-group"
            ><input type="checkbox" v-model="createSourceGroup" data-group-auto />{{ t.groupFromName }}</label
          >
          <b v-if="dialog === 'move'">{{ moveItem ? title(moveItem) : '' }}</b>
          <small v-else>{{ t.group }}</small>
          <Choice
            class="group-choice"
            :label="t.group"
            :options="
              dialog === 'move'
                ? moveOptions
                : dialog === 'subscribe' && createSourceGroup
                  ? [
                      {
                        value: '@subscription',
                        label: name.trim() || t.subscriptionName,
                      },
                    ]
                  : groupOptions
            "
            :model-value="dialog === 'subscribe' && createSourceGroup ? '@subscription' : destination"
            :disabled="
              busy || (dialog === 'subscribe' && createSourceGroup) || (!folders.length && dialog !== 'move')
            "
            @update:model-value="destination = String($event)"
          />
          <small
            v-if="!createSourceGroup && folders.length && (dialog === 'subscribe' || dialog === 'schedule')"
            >{{ t.groupHint }}</small
          >
        </div>
        <template v-if="dialog === 'edit' && editing && connectionFields">
          <small v-if="editing.Subscription" data-overwrite>{{ t.editOverwrite }}</small>
          <Choice
            v-if="editing.Endpoints"
            :label="t.member"
            :options="
              editing.Endpoints.map((node, i) => ({
                value: String(i),
                label: i + 1 + ' · ' + protocol(node) + ' · ' + address(node),
              }))
            "
            :model-value="String(member)"
            :disabled="busy || memberChanged"
            @update:model-value="editConnection(editing!, Number($event))"
          />
          <small v-if="memberChanged">{{ t.memberHint }}</small>
          <small
            v-if="
              editing.Unsupported &&
              (replaceLink ? !input : editing.Host === connectionFields.Host) &&
              !editIssue
            "
            class="bad"
            >{{ issue(editing) }}</small
          >
          <small v-if="connectionFields.RawOnly && !connectionFields.HasDraft">{{ t.repairHint }}</small>
          <label v-if="!connectionFields.RawOnly" class="row follow"
            ><input type="checkbox" v-model="replaceLink" />{{ t.replaceLink }}</label
          >
          <label v-if="replaceLink"
            >{{ t.replacement }}
            <SecretInput
              :key="member"
              :id="editing.ID"
              :member="member"
              field="Draft"
              :saved="connectionFields.HasDraft"
              v-model="input"
              maxlength="65536"
              required
              data-replacement
            />
          </label>
          <ConnectionEditor
            v-if="!connectionFields.RawOnly"
            :key="member"
            :member="member"
            :issue="editIssue"
            v-show="!replaceLink"
            :disabled="replaceLink"
            :entry="editing"
            :fields="connectionFields"
          />
          <small v-if="editIssue" class="bad" role="alert" data-edit-issue>{{
            issue({ Issue: editIssue })
          }}</small>
          <small v-if="connected && (editing.Selected || usesRuleConnection(editing.ID))">{{ t.editActive }}</small>
        </template>
        <template v-else-if="dialog === 'group'"
          ><label
            >{{ t.groupName
            }}<input
              v-model.trim="name"
              maxlength="64"
              required
              :placeholder="t.groupExample"
              autocomplete="off" /></label
        ></template>
        <template v-else-if="dialog === 'deleteGroup'">
          <p>{{ t.groupDeleteHint.replace('{name}', () => name) }}</p>
          <label class="row follow"
            ><input type="checkbox" v-model="deleteMembers" data-purge />{{ t.deleteMembers }}</label
          >
          <small>{{ deleteMembers ? t.purgeHint : t.keepMembers }}</small>
          <span v-if="removalHint" class="remove-effect">{{ removalHint }}</span>
          <span v-if="removingTarget" class="remove-effect">{{ t.removeRuleTarget }}</span>
        </template>
        <template v-else-if="dialog === 'subscribe' || dialog === 'schedule'">
          <label class="row follow"
            ><input type="checkbox" v-model="follow" data-follow />{{ t.scheduleServer }}</label
          >
          <small v-if="follow">{{
            savedSchedule?.ServerHours
              ? savedSchedule.ServerHours + ' ' + t.scheduleUnit
              : savedSchedule?.Updated
                ? t.scheduleMissing
                : t.schedulePending
          }}</small>
          <template v-else>
            <label class="row fixed-hours"
              >{{ t.scheduleHours
              }}<input type="number" v-model="hours" min="1" max="8760" step="1" :placeholder="t.scheduleOff"
            /></label>
            <small>{{ t.scheduleManual }}</small>
          </template>
          <small>{{ t.scheduleIdle }}</small>
        </template>
        <template v-else-if="dialog === 'rule'">
          <div class="ruleTop" :class="{ 'with-connection': showRuleConnection }">
            <label>{{ t.name }}<input v-model.trim="name" maxlength="96" :placeholder="t.example" /></label>
            <span v-if="editGlobal" class="badge direct"><MoveRight :size="15" />{{ t.direct }}</span>
            <div v-else>
              {{ t.action
              }}<Choice
                :label="t.action"
                :model-value="action"
                @update:model-value="action = $event as Action"
                :options="Object.values(actions)"
              />
            </div>
            <div v-if="showRuleConnection" class="rule-connection">
              {{ t.ruleConnection }}
              <Choice
                :label="t.ruleConnection"
                :model-value="ruleConnection"
                @update:model-value="ruleConnection = String($event)"
                :options="ruleOptions"
              />
            </div>
          </div>
          <small v-if="showRuleConnection && ruleConnection && !ruleConnections.has(ruleConnection)" class="bad">
            {{ t.missingConnection }}
          </small>
          <div class="explain"><Info :size="16" />{{ t.orHint }}</div>
          <div v-for="g in editorFields" :key="g.key" class="ruleField">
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
              :aria-label="t.pickExe"
              :data-tip="t.pickPath"
              @click="browse"
            >
              <FolderOpen :size="18" />
            </button>
            <small>{{ g.hint }}</small>
            <small v-if="g.key === 'domains' && fullDNS" class="scopeNotice">{{ t.scope }}</small>
          </div>
        </template>
        <template v-else-if="dialog === 'provider'">
          <div class="dns-fields">
            <label
              >{{ t.dnsName
              }}<input
                required
                v-model.trim="provider.name"
                maxlength="48"
                data-dns-name
                autocomplete="off"
                :placeholder="t.dnsExample"
            /></label>
            <label
              >{{ t.dnsAddress }} · {{ protocols[provider.protocol] }}
              <input
                required
                data-dns-address
                v-model.trim="provider.address"
                :placeholder="
                  provider.protocol === 'https'
                    ? 'https://dns.example.org/dns-query'
                    : provider.protocol === 'tls'
                      ? 'dns.example.org:853'
                      : '10.0.0.53:53'
                "
                maxlength="2048"
                spellcheck="false"
                autocomplete="off"
              />
            </label>
            <template v-if="provider.protocol === 'https' || provider.protocol === 'tls'">
              <label
                >{{ t.dnsPin
                }}<input
                  data-dns-ip
                  v-model.trim="provider.ip"
                  maxlength="45"
                  placeholder="IPv4 / IPv6"
                  spellcheck="false"
                  autocomplete="off"
              /></label>
              <small>{{ t.dnsPinHint }}</small>
            </template>
            <small v-else>{{ t.dnsAddressHint }}</small>
            <small>{{ t.dnsSavedHint }}</small>
            <button
              type="button"
              class="dns-remove bad"
              data-dns-delete
              :disabled="busy"
              v-if="editingDNS"
              @click="removeProvider"
            >
              <Trash2 :size="16" />{{ t.dnsRemove }}
            </button>
          </div>
        </template>
        <template v-else-if="dialog === 'lan'">
          <div class="row">
            <b>{{ t.lanHint }}</b>
            <button
              type="button"
              data-lan-enable
              role="switch"
              class="pref-switch push"
              :aria-label="t.lanEnable"
              :aria-checked="nextLAN.enabled"
              :disabled="busy"
              @click="nextLAN.enabled = !nextLAN.enabled; problem = ''"
            ></button>
          </div>
          <small>{{ t.lanScope }}</small>
          <template v-if="nextLAN.enabled">
            <label class="row fixed-hours">
              {{ t.lanPort }}
              <input
                data-lan-port
                v-model.number="nextLAN.port"
                type="number"
                required
                min="1024"
                max="65535"
                :disabled="busy"
              />
            </label>
            <label class="row follow">
              <input type="checkbox" data-lan-single v-model="singleAddress" :disabled="busy" @change="problem = ''" />
              {{ t.lanSingle }}
            </label>
            <label v-if="singleAddress">
              {{ t.lanAddress }}
              <input
                data-lan-address
                v-model.trim="nextLAN.address"
                required
                maxlength="15"
                placeholder="192.168.1.10"
                autocomplete="off"
                spellcheck="false"
                :disabled="busy"
              />
            </label>
            <small v-else>{{ t.lanAll }}</small>
            <div class="explain"><AlertTriangle :size="17" />{{ t.lanWarning }}</div>
          </template>
          <p v-if="connected && lanChanged">{{ t.reloadHint }}</p>
        </template>
        <template v-else-if="dialog === 'dns'">
          <div class="dns-fields">
            <div>
              <b>{{ t.dnsTransport }}</b>
              <div class="tabs" role="group" :aria-label="t.dnsTransport">
                <button
                  v-for="(label, id) in protocols"
                  type="button"
                  :key="id"
                  :data-protocol="id"
                  :disabled="busy"
                  :class="{ selected: nextDNS.protocol === id }"
                  :aria-pressed="nextDNS.protocol === id"
                  @click="nextDNS = selectTransport(nextDNS, id)"
                >
                  {{ label }}
                </button>
              </div>
            </div>
            <template v-if="nextDNS.provider">
              <div>
                <b>{{ t.dnsProvider }}</b>
                <div class="row dns-providers" data-dns-primary>
                  <Choice
                    :label="t.dnsProvider"
                    :disabled="busy"
                    :options="providers(nextDNS)"
                    :model-value="nextDNS.provider"
                    @update:model-value="nextDNS = selectPrimary(nextDNS, String($event))"
                  />
                  <button
                    type="button"
                    class="icon"
                    data-dns-edit
                    :disabled="busy"
                    v-if="selectedCustom"
                    :aria-label="t.dnsEdit"
                    :data-tip="t.dnsEdit"
                    @click="providerEditor(true)"
                  >
                    <Pencil :size="18" />
                  </button>
                  <button
                    type="button"
                    class="icon"
                    data-dns-add
                    :disabled="busy"
                    :aria-label="t.dnsAdd"
                    :data-tip="t.dnsAdd"
                    @click="providerEditor()"
                  >
                    <Plus :size="20" />
                  </button>
                </div>
              </div>
              <div>
                <b>{{ t.dnsPath }}</b>
                <div class="tabs" role="group" :aria-label="t.dnsPath">
                  <button
                    v-for="(label, id) in paths"
                    type="button"
                    :key="id"
                    :data-path="id"
                    :disabled="busy"
                    :class="{ selected: nextDNS.route === id }"
                    :aria-pressed="nextDNS.route === id"
                    @click="nextDNS.route = id"
                  >
                    {{ label }}
                  </button>
                </div>
              </div>
              <div class="row">
                <div>
                  <b>{{ t.dnsBackup }}</b>
                </div>
                <button
                  type="button"
                  data-fallback
                  role="switch"
                  class="pref-switch push"
                  :aria-label="t.dnsBackup"
                  :disabled="busy"
                  :aria-checked="nextDNS.fallback"
                  @click="toggleFallback"
                ></button>
              </div>
              <Choice
                v-if="nextDNS.fallback"
                data-dns-reserve
                class="dns-reserve"
                :disabled="busy"
                :options="backups"
                :label="t.dnsBackupSelect"
                :model-value="reserve(nextDNS)"
                @update:model-value="nextDNS.backup = String($event)"
              />
            </template>
            <button
              v-else
              type="button"
              class="secondary"
              data-dns-add
              @click="providerEditor()"
              :disabled="busy"
            >
              <Plus :size="17" />{{ t.dnsAdd }} · DoH
            </button>
            <small v-if="!nextDNS.protocol">{{ t.dnsAutoHint }}</small>
            <small v-else-if="nextDNS.protocol === 'system'">{{ t.dnsSystemHint }}</small>
            <small v-else>
              {{ t.dnsScope }}
              <template v-if="nextDNS.route === 'direct'">{{ t.dnsDirectHint }}</template>
            </small>
          </div>
          <p v-if="connected && dnsChanged">{{ t.reloadHint }}</p>
        </template>
        <p v-else-if="dialog === 'quitApp'">{{ t.quitInfo }}</p>
        <template v-else-if="dialog === 'settingsExport'">
          <p>{{ t.fileInfo }}</p>
          <template v-if="dns.custom?.length">
            <label class="row follow"
              ><input type="checkbox" v-model="includeCustom" data-export-dns />{{ t.exportDNS }}</label
            >
            <small>{{ t.exportDNSHint }}</small>
          </template>
          <small v-else>{{ t.exportBuiltin }}</small>
          <small>{{ t.fileWarning }}</small>
        </template>
        <template v-else-if="dialog === 'settingsImport' && preview">
          <p>{{ t.replaceSettings }}</p>
          <div class="settings-preview" data-preview>
            <div class="row">
              {{ t.rules }}<b>{{ preview.rules.length }}</b>
            </div>
            <div v-if="preview.global_bypass" class="row">
              {{ t.globalRules }}<b>{{ preview.global_bypass.rules?.length ?? 0 }} · {{ t.russia }} {{ preview.global_bypass.russiaDisabled ? '−' : '+' }}</b>
            </div>
            <div class="row">
              {{ t.mode }}<b>{{ t[preview.mode] }}</b>
            </div>
            <div class="row">
              DNS<b>{{
                preview.dns
                  ? [providerName(preview.dns), protocols[preview.dns.protocol]].filter(Boolean).join(' · ')
                  : t.keepDNS
              }}</b>
            </div>
            <div class="row">
              {{ t.theme }}<b>{{ preview.dark ? t.dark : t.light }}</b>
            </div>
            <div class="row">
              {{ t.language }}<b>{{ preview.language === 'ru' ? 'Русский' : 'English' }}</b>
            </div>
          </div>
          <label class="row follow"
            ><input type="checkbox" data-apply-prefs v-model="applyPrefs" />{{ t.applyPrefs }}</label
          >
          <div class="settings-preview" v-if="applyPrefs">
            <div v-for="o in options" :key="o.key" class="row">
              {{ t[o.key] }}<b>{{ preview.preferences[o.key] ? t.fileOn : t.fileOff }}</b>
            </div>
          </div>
          <small v-if="connected">{{ t.reloadHint }}</small>
        </template>
        <template v-else-if="dialog === 'zapret' && zapretDialog?.Issue">
          <b :class="{ bad: zapretDialog.Issue !== 'saved' }">{{ t[zapretMessages[zapretDialog.Issue]] }}</b>
          <small v-if="zapretDialog.Service">{{ t.zapretServiceHint }}</small>
          <template v-if="!zapretInfoOnly">
            <p>{{ t.zapretImpact }}</p>
            <p v-if="zapretDialog.Issue === 'file'">{{ t.zapretFileHint }}</p>
            <p v-else-if="zapretDialog.Issue === 'raw'">{{ t.zapretRaw }}</p>
            <p v-else-if="zapretDialog.Legacy">{{ t.zapretLegacy }}</p>
            <p v-else>{{ zapretDialog.Issue === 'missing' ? t.zapretEdit : t.zapretManual }}</p>
            <code class="zapret-option">{{ zapretOption }}</code>
            <small v-if="!zapretDialog.Legacy && zapretDialog.Issue !== 'raw'">{{ t.zapretMerge }}</small>
          </template>
          <p v-if="zapretDialog.Issue !== 'saved'">{{ t.zapretRestart }}</p>
        </template>
        <template v-else-if="dialog === 'mode'">
          <button
            v-for="id in ['selective', 'global'] as const"
            :key="id"
            type="button"
            class="mode"
            :data-mode="id"
            :aria-pressed="nextMode === id"
            :disabled="busy"
            @click="nextMode = id"
          >
            <Split v-if="id === 'selective'" /><Globe2 v-else />
            <span>
              <b>{{ t[id] }}</b>
              <small>{{ id === 'selective' ? t.selectiveHint : t.globalHint }}</small>
            </span>
            <Check v-if="nextMode === id" class="push" />
          </button>
          <p v-if="connected && mode !== nextMode">{{ t.reloadHint }}</p>
        </template>
        <template v-else-if="dialog === 'installRelease'">
          <p>{{ busy ? t.updateProgress : t.updateConfirm }}</p>
          <small v-if="service === 'installed' || service === 'upgrade'">{{ t.updateNetwork }}</small>
          <small v-if="connected || waiting" class="bad">{{ t.interrupt }}</small>
        </template>
        <p v-else-if="dialog === 'serviceNeed'">
          {{ service === 'missing' ? t.serviceNeed : serviceText }}
        </p>
        <p v-else-if="dialog === 'serviceSetup'">
          {{ service === 'upgrade' ? t.serviceUpgradeInfo : t.serviceSetup }}
        </p>
        <p v-else-if="dialog === 'serviceDelete'">{{ t.serviceDelete }}</p>
        <p v-else-if="dialog === 'offline'">
          {{ t.offlineHint }}
        </p>
        <p v-else-if="dialog === 'remove'">
          {{ t.removeHint.replace('{name}', name).replace('{count}', String(count(name))) }}
          <span v-if="removalHint" class="remove-effect">{{ removalHint }}</span>
          <span v-if="removingTarget" class="remove-effect">{{ t.removeRuleTarget }}</span>
        </p>
        <p v-else-if="dialog === 'removeRule'">
          {{ t.removeRuleHint.replace('{name}', () => name) }}
        </p>
        <p v-else-if="dialog !== 'import' && dialog !== 'move'">
          {{ t.reloadHint }}
        </p>
        <small v-if="(dialog === 'rule' || dialog === 'removeRule') && connected && editGlobal === globalMode">{{
          t.interrupt
        }}</small>
        <p v-if="problem" class="bad" role="alert">{{ problem }}</p>
        <div class="row end">
          <button v-if="dialog !== 'offline' && !(dialog === 'zapret' && zapretInfoOnly)" class="secondary" type="button" :disabled="busy" @click="close">
            {{ t.cancel }}
          </button>
          <button class="primary" :disabled="busy || (dialog === 'edit' && !!editIssue)">
            <LoaderCircle v-if="busy" class="spin" :size="17" />{{
              dialog === 'rule' ? t.done : labels[dialog] || t.ok
            }}
          </button>
        </div>
      </form>
    </dialog>
    <button v-if="toast && !dialog" role="status" class="toast" @click="toast = undefined">
      {{ messageText(toast) }}
    </button>
  </div>
</template>
