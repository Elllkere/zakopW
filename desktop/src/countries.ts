import regions from 'flag-icons/country.json'

const assets = import.meta.glob<string>('../node_modules/flag-icons/flags/4x3/*.svg', {
  eager: true,
  query: '?url&no-inline',
  import: 'default',
})
const names = {
  ru: new Intl.DisplayNames('ru', { type: 'region', fallback: 'none' }),
  en: new Intl.DisplayNames('en', { type: 'region', fallback: 'none' }),
}
type Region = { ru: string; en: string; code: string; flag: string }
const byCode = new Map<string, Region>()
const byName = new Map<string, string>()
const cities = new Map<string, string>()
const words = (s: string) =>
  s
    .toLowerCase()
    .replace(/ё/g, 'е')
    .match(/[\p{L}]+/gu) ?? []
const key = (s: string) => words(s).join(' ')
function remember(map: Map<string, string>, text: string, code: string) {
  const k = key(text)
  if (k) map.set(k, map.has(k) && map.get(k) !== code ? '' : code)
}
for (const item of regions) {
  const code = item.code.toUpperCase()
  if (!item.iso || !/^[A-Z]{2}$/.test(code)) continue
  const flag = assets['../node_modules/flag-icons/' + item.flag_4x3]
  if (!flag) continue
  const ru = names.ru.of(code) ?? item.name
  const en = names.en.of(code) ?? item.name
  byCode.set(code, { ru, en, flag, code })
  for (const name of [item.name, ru, en]) remember(byName, name, code)
  if (item.capital) remember(cities, item.capital, code)
}
for (const [alias, code] of Object.entries({
  usa: 'US',
  'united states of america': 'US',
  uk: 'GB',
  'great britain': 'GB',
  англия: 'GB',
  голландия: 'NL',
  рф: 'RU',
  uae: 'AE',
  deutschland: 'DE',
  türkiye: 'TR',
}))
  remember(byName, alias, code)
for (const [city, code] of Object.entries({
  amsterdam: 'NL',
  амстердам: 'NL',
  frankfurt: 'DE',
  франкфурт: 'DE',
  berlin: 'DE',
  берлин: 'DE',
  париж: 'FR',
  лондон: 'GB',
  'new york': 'US',
  'нью йорк': 'US',
  хельсинки: 'FI',
  стокгольм: 'SE',
  варшава: 'PL',
  рига: 'LV',
  таллин: 'EE',
  таллинн: 'EE',
  москва: 'RU',
  istanbul: 'TR',
  стамбул: 'TR',
  dubai: 'AE',
  дубай: 'AE',
  tokyo: 'JP',
  токио: 'JP',
  helsinki: 'FI',
  'los angeles': 'US',
  'лос анджелес': 'US',
  'санкт петербург': 'RU',
  'saint petersburg': 'RU',
  munich: 'DE',
  мюнхен: 'DE',
  дюссельдорф: 'DE',
  dusseldorf: 'DE',
  düsseldorf: 'DE',
  милан: 'IT',
  milan: 'IT',
  вена: 'AT',
  прага: 'CZ',
  мадрид: 'ES',
  брюссель: 'BE',
  сеул: 'KR',
  осло: 'NO',
  zurich: 'CH',
  цюрих: 'CH',
}))
  remember(cities, city, code)

function matchPhrase(label: string, dict: Map<string, string>) {
  const tokens = words(label)
  const found = new Set<string>()
  for (let i = 0; i < tokens.length; i++) {
    for (let n = Math.min(10, tokens.length - i); n > 0; n--) {
      const hit = dict.get(tokens.slice(i, i + n).join(' '))
      if (hit) {
        found.add(hit)
        i += n - 1
        break
      }
    }
  }
  return found.size === 1 ? [...found][0] : found.size ? 'ambiguous' : ''
}

export function leadingFlag(label: string) {
  const flag = label.trimStart().match(/^[\u{1F1E6}-\u{1F1FF}]{2}/u)?.[0]
  if (!flag) return
  return byCode.get(Array.from(flag, (c) => String.fromCharCode(c.codePointAt(0)! - 0x1f1e6 + 65)).join(''))
}

// Ignore hostnames (including the default host:port label) so that ccTLDs
// and strings such as "in.example.org" never become evidence of location.
export function labelCountry(label: string, host: string) {
  const clean = (host ? label.replaceAll(host, ' ') : label).replace(/[\w-]+(?:\.[\w-]+)+/g, ' ')
  const flags = new Set<string>()
  for (const flag of clean.match(/[\u{1F1E6}-\u{1F1FF}]{2}/gu) ?? []) {
    const code = Array.from(flag, (c) => String.fromCharCode(c.codePointAt(0)! - 0x1f1e6 + 65)).join('')
    if (byCode.has(code)) flags.add(code)
  }
  if (flags.size) return flags.size === 1 ? byCode.get([...flags][0]) : undefined
  const named = matchPhrase(clean, byName)
  if (named) return byCode.get(named)
  const codes = new Set(
    (clean.match(/(?<!\p{L})[A-Z]{2}(?!\p{L})/gu) ?? []).filter((code) => byCode.has(code)),
  )
  if (codes.size) return codes.size === 1 ? byCode.get([...codes][0]) : undefined
  return byCode.get(matchPhrase(clean, cities))
}
export function exitCountry(code: string) {
  return byCode.get(code)
}

// Keep imported labels intact for editing and search. Only the display
// text drops recognized place names and flags already covered by the badge.
export function connectionName(label: string) {
  let text = label.replace(/[\u{1F1E6}-\u{1F1FF}]{2}\uFE0F?/gu, ' ')
  const tokens = [...text.matchAll(/\p{L}+/gu)]
  const parts: string[] = []
  let start = 0
  for (let i = 0; i < tokens.length; i++) {
    for (let n = Math.min(10, tokens.length - i); n > 0; n--) {
      const end = tokens[i + n - 1].index! + tokens[i + n - 1][0].length
      const phrase = text.slice(tokens[i].index, end)
      if (!/^[\p{L}\s’'–-]+$/u.test(phrase)) continue
      const name = key(phrase)
      if (!cities.has(name) && !byName.has(name)) continue
      parts.push(text.slice(start, tokens[i].index))
      start = end
      i += n - 1
      break
    }
  }
  parts.push(text.slice(start))
  text = parts.join(' ').replace(/\(\s*\)|\[\s*\]/g, ' ')
  return text
    .replace(/^[\s·|,.:/–—_-]+|[\s·|,.:/–—_-]+$/g, '')
    .replace(/\s+([·|–—-]\s+)+/g, ' · ')
    .replace(/\s+/g, ' ')
}
