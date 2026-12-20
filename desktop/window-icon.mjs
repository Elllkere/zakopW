import { readFileSync, writeFileSync } from 'node:fs'
import assert from 'node:assert/strict'

// Keep the default group at Wails ID 3. RT_ICON images have a separate ID space.
const path = new URL('./rsrc_windows_amd64.syso', import.meta.url)
const coff = readFileSync(path)
assert.equal(coff.readUInt16LE(0), 0x8664)
assert.equal(coff.readUInt16LE(2), 1)
assert.equal(coff.toString('ascii', 20, 25), '.rsrc')
const root = coff.readUInt32LE(40)
function entries(offset) {
  assert.equal(coff.readUInt16LE(offset + 12), 0)
  return Array.from({ length: coff.readUInt16LE(offset + 14) }, (_, i) => offset + 16 + 8 * i)
}
const icons = entries(root).find((pos) => coff.readUInt32LE(pos) === 14)
assert.ok(icons)
const group = coff.readUInt32LE(icons + 4)
assert.ok(group >= 0x80000000)
const ids = entries(root + (group & 0x7fffffff))
assert.equal(ids.length, 3)
assert.equal(coff.readUInt32LE(ids[0]), 2)
ids.forEach((offset, index) => coff.writeUInt32LE(3 + index, offset))
writeFileSync(path, coff)
