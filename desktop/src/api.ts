export type CheckResult = {
  ID: string
  Country: string
  Millis: number
  Members?: number[] | null
  Partial?: boolean
}
export type ConnectionGroup = { ID: string; Name: string; Last: string }
export type Endpoint = {
  Host: string
  Port: number
  Scheme: string
  Transport?: string
}
export type Entry = {
  Endpoints?: Endpoint[]
  Group: string
  SourceGroup: string
  Moved: boolean
  Unsupported?: boolean
  Issue?: string
  SourceOnly?: boolean
  ID: string
  Source: string
  Label: string
  Scheme: string
  Transport?: string
  FinalMask?: boolean
  Host: string
  Port: number
  Selected: boolean
  Subscription: boolean
  Schedule: {
    Usage?: {
      Used: number
      Total: number
      Expires: number
      HasUsed: boolean
      HasTotal: boolean
      HasExpiry: boolean
    }
    Failure: string
    Follow: boolean
    Hours: number
    ServerHours: number
    Updated: number
    RetryAfter: number
  }
}
export type ConnectionFields = {
  Host: string
  Port: number
  RawOnly: boolean
  HasDraft: boolean
  Extra: string
  QUIC: string
  Scheme: string
  Transport: string
  Path: string
  WSHost: string
  Mode: string
  ServiceName: string
  Authority: string
  SNI: string
  ALPN: string
  Fingerprint: string
  Flow: string
  PublicKey: string
  ShortID: string
  SpiderX: string
  SupportsX25519MLKEM768: string
  Method: string
  Obfs: string
  Auth: boolean
  User: string
  Password: string
  ObfsPassword: string
  Fragments: {
    Packets: string
    Lengths: string
    Delays: string
    MaxSplit: string
  }[]
}
export type Action = 'proxy' | 'direct' | 'block'
export type Rule = {
  name: string
  action: Action
  connection?: string
  disabled?: boolean
  processes: string[]
  domains: string[]
  excludedDomains?: string[]
  processBypass?: string[]
  prefixes: string[]
}
export type Rules = Rule[]
export type DNSProvider = {
  name: string
  protocol: DNS['protocol']
  address: string
  ip?: string
}
export type DNS = {
  protocol: '' | 'system' | 'https' | 'tls' | 'udp' | 'tcp'
  provider: string
  custom?: DNSProvider[]
  backup?: string
  route: '' | 'proxy' | 'direct'
  fallback: boolean
}
export type Mode = 'selective' | 'global'
export type State = 'waiting' | 'offline' | 'connected' | 'disconnected'
export type Rate = { Generation: number; Down: number; Up: number }
export type ZapretReport = {
  Issue: '' | 'missing' | 'legacy' | 'custom' | 'unknown' | 'raw' | 'file' | 'changed' | 'saved'
  Legacy: boolean
  Service: boolean
}
export type NetworkReport = { NetworkVersion: string } & Record<
  'TUN' | 'Routes' | 'Driver' | 'Marker' | 'LocalDNS' | 'SystemDNS',
  '' | 'ok' | 'timeout' | 'failed' | 'empty' | 'unexpected' | 'fake' | 'unknown'
>
export type SiteResult = {
  State: 'ok' | 'failed' | 'timeout' | 'dns' | 'restricted' | 'limited' | 'redirect'
  Status: number
  Millis: number
  Country: string
  Path: 'tun' | 'outside' | ''
}
export type Preferences = {
  AutoStart: boolean
  CloseToTray: boolean
}
export type GlobalBypass = { russiaDisabled?: boolean; rules?: Rules }
export type SettingsFile = {
  global_bypass?: GlobalBypass
  format: string
  domain_syntax: string
  mode: Mode
  dns?: DNS
  rules: Rules
  language: 'ru' | 'en'
  dark: boolean
  preferences: Preferences
}
export type ServiceState = '' | 'missing' | 'installed' | 'conflict' | 'upgrade'
export type LANProxy = { enabled: boolean; address: string; port: number }
export type ReleaseInfo = {
  Status: 'current' | 'available' | 'failed' | 'invalid' | 'empty' | 'unavailable'
  Version: string
}
type Desktop = {
  CheckUpdate(force: boolean): Promise<ReleaseInfo>
  InstallUpdate(version: string): Promise<string>
  NetworkService?(): Promise<ServiceState>

  SetupNetwork(action: 'install' | 'remove'): Promise<void>
  QuitApp(): Promise<void>
  OpenSettings(): Promise<SettingsFile | null>
  ExportSettings(language: string, dark: boolean, includeCustom: boolean): Promise<boolean>
  ApplySettings(file: SettingsFile, withPreferences: boolean): Promise<void>
  Preferences(): Promise<Preferences>
  SetPreference(name: keyof Preferences, enabled: boolean): Promise<void>
  SetLanguage(language: string): Promise<void>
  ValidateDNS(settings: DNS): Promise<void>
  SetDNS(settings: DNS): Promise<void>
  SetLAN(settings: LANProxy): Promise<void>
  SetMode(mode: Mode): Promise<void>
  SetAdvancedMode(enabled: boolean): Promise<void>
  Revision(): Promise<number>
  ActiveCountry(id: string): Promise<string>
  ChooseSiteIcon(): Promise<string>
  CheckWebsite(address: string): Promise<SiteResult>
  CheckSite(id: string): Promise<SiteResult>
  CheckConnections(ids: string[], mode: string): Promise<CheckResult[]>
  CheckConnection(id: string, mode: string): Promise<CheckResult[]>
  CancelChecks(): Promise<void>
  Paste(): Promise<{ Text: string; Subscription: boolean }>
  RevealConnection(id: string, member: number, field: string): Promise<string>
  RevealSubscriptionURL(name: string): Promise<string>
  ConnectionIssue(edit: Parameters<Desktop['EditConnection']>[0]): Promise<string>
  ConnectionFields(id: string, member: number): Promise<ConnectionFields>
  EditConnection(edit: {
    Member: number
    ID: string
    Label: string
    Host: string
    Port: number
    Fields?: ConnectionFields
    Replacement: string
  }): Promise<void>
  ImportInto(name: string, raw: string, group: string): Promise<void>
  Subscription(
    name: string,
    address: string,
    original: string,
    follow: boolean,
    hours: number,
    group: string,
  ): Promise<void>
  Load(): Promise<{
    Edition: 'Lab' | 'Pilot' | 'Portable'
    Version: string
    UpgradePending: boolean

    Revision: number
    LAN: LANProxy
    DNS: DNS
    Mode: Mode
    RussiaDomains: string[]
    GlobalBypass: GlobalBypass
    AdvancedMode: boolean
    Rules: Rules
    Entries: Entry[]
    Groups: ConnectionGroup[]
    State: State
  }>
  Browse(language: string): Promise<string>
  Validate(rules: Rules): Promise<void>
  SetGlobalBypass(settings: GlobalBypass): Promise<void>
  Save(rules: Rules): Promise<void>
  Catalog(action: string, name: string, value: string): Promise<void>
  Control(action: string): Promise<void>
  WaitPhase?(): Promise<string>
  Status(): Promise<State>
  ZapretStatus(): Promise<ZapretReport>
  Traffic(): Promise<Rate>
  DiagnoseNetwork(): Promise<NetworkReport>
}
type RuntimeEvents = {
  'tray-change': string
  'release-checked': ReleaseInfo
  'network-recovery': { Kind: 'lost' | 'connect' | 'reload'; Failure: string }
}
declare global {
  interface Window {
    go?: { main: { App: Desktop } }
    runtime?: {
      WindowMinimise(): void
      ClipboardSetText(text: string): Promise<boolean>
      WindowToggleMaximise(): void
      EventsOn?<K extends keyof RuntimeEvents>(name: K, handler: (data: RuntimeEvents[K]) => void): () => void
      Quit(): void
    }
  }
}
export const api = window.go?.main.App
export const frame = window.runtime
