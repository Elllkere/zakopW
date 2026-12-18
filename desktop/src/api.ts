export type Entry = {
  ID: string
  Source: string
  Label: string
  Scheme: string
  Host: string
  Port: number
  Selected: boolean
  Subscription: boolean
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
export type State = 'offline' | 'connected' | 'disconnected'
export type Rate = { Generation: number; Down: number; Up: number }
type Desktop = {
  Load(): Promise<{ Rules: Rules; Entries: Entry[]; State: State }>
  Browse(): Promise<string>
  Validate(rules: Rules): Promise<void>
  Save(rules: Rules): Promise<void>
  Catalog(action: string, name: string, value: string): Promise<void>
  Control(action: string): Promise<void>
  Status(): Promise<State>
  Traffic(): Promise<Rate>
}
declare global {
  interface Window {
    go?: { main: { App: Desktop } }
    runtime?: { WindowMinimise(): void; WindowToggleMaximise(): void; Quit(): void }
  }
}
export const api = window.go?.main.App
export const frame = window.runtime
