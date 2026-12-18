import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { Resvg } from '@resvg/resvg-js'
const svg = readFileSync('src/mark.svg')
const render = (value) => new Resvg(svg, { fitTo: { mode: 'width', value } }).render().asPng()
mkdirSync('assets', { recursive: true })
mkdirSync('public', { recursive: true })
writeFileSync(
  'public/Manrope-LICENSE.txt',
  readFileSync('node_modules/@fontsource-variable/manrope/LICENSE'),
)
writeFileSync('assets/zakopW.png', render(512))
const sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
const table = Buffer.alloc(6 + 16 * sizes.length)
table.writeUInt16LE(1, 2)
table.writeUInt16LE(sizes.length, 4)
let pos = table.length
const images = sizes.map((size, i) => {
  const bytes = render(size),
    p = 6 + i * 16
  table[p] = table[p + 1] = size % 256
  table.writeUInt16LE(1, p + 4)
  table.writeUInt16LE(32, p + 6)
  table.writeUInt32LE(bytes.length, p + 8)
  table.writeUInt32LE(pos, p + 12)
  pos += bytes.length
  return bytes
})
writeFileSync('assets/zakopW.ico', Buffer.concat([table, ...images]))
