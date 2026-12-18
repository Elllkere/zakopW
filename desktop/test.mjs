import { chromium } from 'playwright-core'
import { existsSync } from 'node:fs'
import assert from 'node:assert/strict'
const executablePath = [
  process.env.CHROME_PATH,
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
].find((p) => p && existsSync(p))
const browser = await chromium.launch({
  executablePath,
  headless: true,
  args: ['--allow-file-access-from-files'],
})
try {
  const page = await browser.newPage({ viewport: { width: 1120, height: 744 } })
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(m.text())
  })
  await page.addInitScript(() => {
    let sample = 0,
      generation = 0
    window.trafficCalls = 0
    const entries = [
      {
        ID: '1',
        Source: 'Demo',
        Label: 'Нидерланды · Амстердам',
        Host: 'demo.example.org',
        Port: 443,
        Scheme: 'vless',
        Subscription: true,
        Selected: true,
      },
    ]
    const data = {
      State: 'disconnected',
      Entries: entries,
      Rules: [
        {
          name: 'Cloudflare',
          action: 'direct',
          processes: [],
          domains: ['.cloudflare.com'],
          prefixes: ['203.0.113.0/24'],
        },
        {
          name: 'Discord и браузер',
          action: 'proxy',
          processes: ['Discord.exe', 'Browser.exe'],
          domains: ['.discord.com', '.discord.gg', '.discord.media'],
          prefixes: ['203.0.113.0/24'],
        },
        {
          name: 'Фоновая аналитика',
          action: 'block',
          processes: [],
          domains: ['equal:analytics.example.org'],
          prefixes: [],
        },
      ],
    }
    if (location.hash === '#empty') {
      data.Entries = []
      data.Rules = []
      data.State = 'offline'
    }
    window.go = {
      main: {
        App: {
          Load: async () => structuredClone(data),
          Status: async () => data.State,
          Validate: async () => {},
          Save: async (r) => {
            data.Rules = JSON.parse(JSON.stringify(r))
          },
          Catalog: async (action, name) => {
            if (action === 'select') entries[0].Selected = name === '1'
          },
          Control: async (action) => {
            if (action !== 'disconnect') generation++
            data.State = action === 'disconnect' ? 'disconnected' : 'connected'
          },
          Browse: async () => 'C:\\Apps\\Player\\Player.exe',
          Traffic: async () => {
            window.trafficCalls++
            const i = Math.min(sample++, 60)
            const wave = (c, w, a) => Math.exp(-((i - c) ** 2) / w) * a
            return {
              Generation: generation,
              Down:
                1048576 *
                (1.9 +
                  Math.sin(i * 0.65) * 0.63 +
                  wave(12, 13, 4) +
                  wave(28, 26, 6.3) +
                  wave(46, 8, 4) +
                  wave(58, 15, 2.4) +
                  Math.sin(i * 1.76) * 0.27),
              Up:
                1048576 *
                (0.61 +
                  Math.sin(i * 0.82) * 0.22 +
                  wave(18, 9, 1.66) +
                  wave(33, 14, 1.02) +
                  wave(51, 19, 1.09)),
            }
          },
        },
      },
    }
    const original = window.setInterval
    window.setInterval = (cb, ms) =>
      ms === 1000
        ? original(() => {
            if (sample < 61) cb()
          }, 5)
        : original(cb, ms)
  })
  await page.goto(new URL('./ui/dist/index.html', import.meta.url).href)
  page.setDefaultTimeout(4000)
  const button = (name) => page.getByRole('button', { name, exact: true })
  const click = async (name) => button(name).click()
  const shot = async (name) => {
    await page.evaluate(() => document.fonts.ready)
    assert.ok(
      await page.evaluate(
        () =>
          document.documentElement.scrollWidth <= innerWidth &&
          document.documentElement.scrollHeight <= innerHeight,
      ),
    )
    await page.screenshot({ path: '../docs/desktop-' + name + '.png', animations: 'disabled' })
  }
  await page.getByText('Нидерланды · Амстердам', { exact: true }).waitFor()
  assert.equal(await page.evaluate(() => window.trafficCalls), 0)
  await click('Подключиться')
  await page.getByRole('status').click()
  await page.waitForTimeout(650)
  assert.ok(
    await page.locator('.hero').evaluate((el) => getComputedStyle(el).backgroundImage.includes('sky-')),
  )
  await shot('overview')
  await button('Reload').hover()
  await page.getByRole('tooltip').waitFor()
  await shot('tooltip')
  await click('Интервал')
  await page.getByRole('option', { name: '5 мин' }).click()
  await click('Интервал')
  await page.keyboard.press('Escape')
  await click('Интервал')
  await page.getByRole('option', { name: '1 мин' }).click()
  await click('Тёмная тема')
  await page.setViewportSize({ width: 940, height: 650 })
  await shot('dark')
  await click('Отключиться')
  await page.getByText('Нет активного подключения').waitFor()
  assert.equal(await page.locator('.chart g path[fill=none]').first().getAttribute('d'), '')
  await page.getByRole('status').click()
  await click('Светлая тема')
  await page.setViewportSize({ width: 1120, height: 744 })
  await click('Правила')
  await shot('rules')
  await button('Ниже').first().click()
  assert.equal(await page.locator('.ruleName b').first().innerText(), 'Discord и браузер')
  await button('Изменить').first().click()
  await page.locator('#domains').fill('goog\nequal:google.com')
  await page.locator('.scopeNotice').waitFor()
  await click('Действие')
  await page.getByRole('option', { name: 'Блокировка' }).waitFor()
  await shot('editor')
  await page.keyboard.press('Escape')
  await page.keyboard.press('Escape')
  await click('Добавить правило')
  await page.locator('dialog input').fill('Видеосвязь')
  await page.locator('#domains').fill('a.example.org\n.b.example.org')
  await page.locator('#prefixes').fill('203.0.113.2, 203.0.113.7')
  await page.locator('#processes').fill('Zoom.exe, Discord.exe')
  await click('Выбрать EXE')
  await click('Действие')
  await page.getByRole('option', { name: 'Блокировка' }).click()
  await page.locator('dialog .primary').click()
  await page.getByText('Поиск по строке включает', { exact: false }).waitFor()
  await click('Сохранить')
  const saved = await page.evaluate(async () => (await window.go.main.App.Load()).Rules)
  assert.equal(saved[0].name, 'Discord и браузер')
  assert.equal(saved[3].processes.length, 3)
  assert.equal(saved[3].prefixes.length, 2)
  assert.equal(saved[3].domains.length, 2)
  assert.equal(saved[3].action, 'block')
  await page.getByText('Правила сохранены', { exact: true }).waitFor()
  await click('Обзор')
  await click('Подключиться')
  await button('Отключиться').waitFor()
  await click('Reload')
  await click('Перезапустить')
  await click('Отключиться')
  await click('Подключения')
  await page.getByRole('status').click()
  assert.ok(
    await page.locator('.search').evaluate((el) => {
      const y = (child) => child.getBoundingClientRect().top + child.getBoundingClientRect().height / 2
      return Math.abs(y(el.querySelector('input')) - y(el.querySelector('svg'))) < 1
    }),
  )
  await shot('connections')
  await click('Выбрано')
  await click('Выбрать')
  await click('Добавить подключение')
  await page.locator('dialog textarea').fill('fake')
  assert.equal(
    await page.locator('dialog textarea').evaluate((x) => getComputedStyle(x).webkitTextSecurity),
    'disc',
  )
  await page.keyboard.press('Escape')
  for (const key of ['Подписки', 'Журнал', 'Настройки', 'Обзор']) await click(key)
  await page.goto(new URL('./ui/dist/index.html#empty', import.meta.url).href)
  await page.reload()
  await page.getByText('Выбрать подключение', { exact: true }).waitFor()
  assert.ok(await button('Подключиться').isDisabled())
  await page.getByText('Не выбрано подключение').waitFor()
  await shot('empty')
  await click('Правила')
  await page.getByText('Пока нет правил').waitFor()
  await click('Добавить правило')
  await click('Выбрать EXE')
  await page.locator('dialog .primary').click()
  await click('Обзор')
  await click('Отменить изменения')
  await page.getByText('Не выбрано подключение').waitFor()
  assert.deepEqual(errors, [])
  console.log('Desktop interaction checks passed')
} finally {
  await browser.close()
}
