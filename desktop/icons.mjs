import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { Resvg } from '@resvg/resvg-js'
const svg = readFileSync('src/mark.svg', 'utf8')
const render = (value, source = svg) =>
  new Resvg(source, { fitTo: { mode: 'width', value } }).render().asPng()
mkdirSync('assets', { recursive: true })
mkdirSync('public', { recursive: true })
writeFileSync('public/Manrope-LICENSE.txt', readFileSync('node_modules/@fontsource-variable/manrope/LICENSE'))
writeFileSync('assets/zakopW.png', render(512))
const sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
const blue = ['#66caff', '#3387ff', '#3449ed', '#99deff', '#abe3ff', '#1942cd']
for (const [name, palette] of Object.entries({
  zakopW: blue,
  selective: ['#64edd8', '#0cbba1', '#00887c', '#adfff2', '#bffff2', '#006b62'],
  global: ['#d4adff', '#995fff', '#6632d6', '#e4caff', '#f0dcff', '#5617b4'],
})) {
  const source = blue.reduce((text, color, i) => text.replaceAll(color, palette[i]), svg)
  const table = Buffer.alloc(6 + 16 * sizes.length)
  table.writeUInt16LE(1, 2)
  table.writeUInt16LE(sizes.length, 4)
  let pos = table.length
  const images = sizes.map((size, i) => {
    const bytes = render(size, source),
      p = 6 + i * 16
    table[p] = table[p + 1] = size % 256
    table.writeUInt16LE(1, p + 4)
    table.writeUInt16LE(32, p + 6)
    table.writeUInt32LE(bytes.length, p + 8)
    table.writeUInt32LE(pos, p + 12)
    pos += bytes.length
    return bytes
  })
  writeFileSync(`assets/${name}.ico`, Buffer.concat([table, ...images]))
}
