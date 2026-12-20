import type { DNS, DNSProvider } from './api'

export function providers(d: DNS) {
  return [
    { value: 'cloudflare', label: 'Cloudflare' },
    { value: 'google', label: 'Google' },
    ...(d.custom ?? [])
      .filter((p) => p.protocol === d.protocol)
      .map((p) => ({ value: 'custom:' + p.name, label: p.name })),
  ]
}
export function providerName(d: DNS) {
  return providers(d).find((p) => p.value === d.provider)?.label
}
export function reserve(d: DNS) {
  return d.backup || (d.provider === 'cloudflare' ? 'google' : 'cloudflare')
}
export function selectPrimary(d: DNS, id: string): DNS {
  const backup = reserve(d)
  const copy = { ...d, provider: id }
  if (d.fallback) copy.backup = backup === id ? d.provider : backup
  return copy
}
export function selectTransport(d: DNS, protocol: DNS['protocol']): DNS {
  if (protocol === d.protocol) return d
  if (!protocol || protocol === 'system')
    return { protocol, provider: '', route: '', fallback: false, custom: d.custom }
  const copy: DNS = {
    protocol,
    provider: d.provider || 'cloudflare',
    route: d.route || 'proxy',
    fallback: d.fallback,
    custom: d.custom,
  }
  const available = providers(copy)
  if (!available.some((p) => p.value === copy.provider)) copy.provider = 'cloudflare'
  if (copy.fallback && d.backup !== copy.provider && available.some((p) => p.value === d.backup))
    copy.backup = d.backup
  return copy
}

export function changeProvider(d: DNS, editing: string, item?: DNSProvider): DNS {
  const copy = selectTransport(d, item?.protocol ?? d.protocol)
  const list = (d.custom ?? []).filter(
    (p) => !editing || p.protocol !== copy.protocol || 'custom:' + p.name !== editing,
  )
  if (item) list.push(item)
  const out = { ...copy, custom: list }
  if (editing && out.backup === editing) delete out.backup
  if (!item) {
    out.provider = out.backup === 'cloudflare' ? 'google' : 'cloudflare'
    return out
  }
  return selectPrimary(out, 'custom:' + item.name)
}
