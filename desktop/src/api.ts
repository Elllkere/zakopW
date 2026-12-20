export type ConnectionGroup = { ID: string; Name: string; Last: string }
export type Entry = {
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
export type Action = 'proxy' | 'direct' | 'block'
export type Rule = {
  name: string
  action: Action
  processes: string[]
  domains: string[]
  prefixes: string[]
}
export type Rules = Rule[]
export type DNSProvider = { name: string; protocol: DNS['protocol']; address: string; ip?: string }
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
export type SettingsFile = {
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
type Desktop = {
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
  SetMode(mode: Mode): Promise<void>
  Revision(): Promise<number>
  ActiveCountry(id: string): Promise<string>
  ChooseSiteIcon(): Promise<string>
  CheckWebsite(address: string): Promise<SiteResult>
  CheckSite(id: string): Promise<SiteResult>
  CheckConnections(ids: string[], mode: string): Promise<{ ID: string; Country: string; Millis: number }[]>
  CancelChecks(): Promise<void>
  Paste(): Promise<{ Text: string; Subscription: boolean }>
  EditConnection(edit: {
    ID: string
    Label: string
    Host: string
    Port: number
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

    Revision: number
    DNS: DNS
    Mode: Mode
    Rules: Rules
    Entries: Entry[]
    Groups: ConnectionGroup[]
    State: State
  }>
  Browse(language: string): Promise<string>
  Validate(rules: Rules): Promise<void>
  Save(rules: Rules): Promise<void>
  Catalog(action: string, name: string, value: string): Promise<void>
  Control(action: string): Promise<void>
  WaitPhase?(): Promise<string>
  Status(): Promise<State>
  Traffic(): Promise<Rate>
}
declare global {
  interface Window {
    go?: { main: { App: Desktop } }
    runtime?: {
      WindowMinimise(): void
      WindowToggleMaximise(): void
      EventsOn?(name: string, handler: (error: string) => void): () => void
      Quit(): void
    }
  }
}
export const api = window.go?.main.App
export const frame = window.runtime
