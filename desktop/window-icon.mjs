import { readFileSync, writeFileSync } from 'node:fs'
import assert from 'node:assert/strict'

// rsrc numbers the manifest 1, the icon group 2 and its images 3+.
// Wails v2.17.3 loads RT_GROUP_ICON 3. IDs are local to each resource type.
// Change the sole group ID before linking, never the individual RT_ICONs.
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
assert.equal(ids.length, 1)
assert.equal(coff.readUInt32LE(ids[0]), 2)
coff.writeUInt32LE(3, ids[0])
writeFileSync(path, coff)
