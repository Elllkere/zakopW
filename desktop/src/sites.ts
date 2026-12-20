export type Website = { id: string; name: string; url: string; svg?: string }
export const defaults: Website[] = [
  { id: 'youtube', name: 'YouTube', url: 'https://www.youtube.com/' },
  { id: 'discord', name: 'Discord', url: 'https://discord.com/api/v10/gateway' },
  { id: 'chatgpt', name: 'ChatGPT', url: 'https://chatgpt.com/' },
  { id: 'claude', name: 'Claude', url: 'https://claude.ai/' },
  { id: 'gemini', name: 'Gemini', url: 'https://gemini.google.com/' },
  { id: 'netflix', name: 'Netflix', url: 'https://www.netflix.com/' },
  { id: 'spotify', name: 'Spotify', url: 'https://open.spotify.com/' },
  { id: 'github', name: 'GitHub', url: 'https://github.com/' },
  { id: 'cloudflare', name: 'Cloudflare', url: 'https://www.cloudflare.com/cdn-cgi/trace' },
]
export const siteKey = 'websiteTests.v1'

export function publicURL(raw: string) {
  try {
    if (!/^https:\/\/[^/?#@\\]+(\/[^?#\\]*)?$/i.test(raw)) return ''
    const u = new URL(raw)
    const labels = u.hostname.split('.')
    if (
      u.port ||
      u.href.length > 2048 ||
      labels.length < 2 ||
      u.hostname.length > 253 ||
      labels.some((l) => !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) ||
      !/^[a-z].+/.test(labels.at(-1)!) ||
      /\.(local|internal|lan|localhost|home\.arpa)$/.test(u.hostname)
    )
      return ''
    return u.href
  } catch {
    return ''
  }
}

const shapes = new Set(
  'svg title desc path circle ellipse rect polygon polyline line g defs clipPath linearGradient radialGradient stop mask'.split(
    ' ',
  ),
)
const attributes = new Set(
  'xmlns viewBox width height x y x1 y1 x2 y2 rx ry r cx cy fx fy d points transform opacity fill fill-rule fill-opacity stroke stroke-linecap stroke-linejoin stroke-width stroke-opacity stroke-miterlimit stroke-dasharray stroke-dashoffset clip-path clip-rule mask id gradientUnits gradientTransform offset stop-color stop-opacity color preserveAspectRatio role aria-hidden aria-label'.split(
    ' ',
  ),
)
// Only static vector primitives. Never insert an uploaded document into the UI.
export function validIcon(raw: string) {
  if (
    typeof raw !== 'string' ||
    new Blob([raw]).size > 65536 ||
    /<!DOCTYPE|<\?(?!xml\s)|<\?xml-stylesheet/i.test(raw)
  )
    return false
  const doc = new DOMParser().parseFromString(raw, 'image/svg+xml')
  if (
    doc.documentElement.localName !== 'svg' ||
    doc.querySelector('parsererror') ||
    !doc.querySelector('path,circle,ellipse,rect,polygon,polyline,line')
  )
    return false
  for (const el of doc.querySelectorAll('*')) {
    if (el.namespaceURI !== 'http://www.w3.org/2000/svg' || !shapes.has(el.localName)) return false
    for (const { name, value } of el.attributes) {
      if (
        !attributes.has(name) ||
        /[\\]|\/\*/.test(value) ||
        (/url\s*\(/i.test(value) && !/^url\(#[\w.-]+\)$/.test(value))
      )
        return false
    }
  }
  return true
}

export function readSites(): Website[] {
  try {
    const raw = JSON.parse(localStorage.getItem(siteKey) ?? 'null')
    if (
      Array.isArray(raw) &&
      new Set(raw.map((s) => s.id)).size === raw.length &&
      raw.every(
        (s) =>
          typeof s.id === 'string' &&
          (defaults.some((d) => d.id === s.id) || /^site-[a-f0-9-]+$/.test(s.id)) &&
          typeof s.name === 'string' &&
          s.name.trim() &&
          s.name.length <= 64 &&
          typeof s.url === 'string' &&
          publicURL(s.url) &&
          (!s.svg || validIcon(s.svg)),
      )
    )
      return raw
  } catch {}
  return defaults.slice()
}
