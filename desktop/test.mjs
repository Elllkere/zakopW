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
  const page = await browser.newPage({
    locale: 'ru-RU',
    viewport: { width: 1120, height: 744 },
  })
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(m.text())
  })
  await page.addInitScript(() => {
    let sample = 0,
      generation = 0
    window.trafficCalls = 0
    let subscriptionURL = 'https://demo.example.org/feed'
    window.urlReveals = 0
    const entries = [
      {
        ID: '1',
        Source: 'Demo',
        Label: 'Нидерланды · Амстердам · Premium 01',
        Host: 'demo.example.org',
        Port: 443,
        Scheme: 'vless',
        Subscription: true,
        Schedule: {
          Follow: false,
          Hours: 0,
          ServerHours: 12,
          Updated: 1800000000,
          RetryAfter: 0,
          Usage: {
            HasUsed: true,
            HasTotal: true,
            HasExpiry: true,
            Used: 2 ** 30,
            Total: 4 * 2 ** 30,
            Expires: 2051222400,
          },
        },
        Selected: true,
      },
    ]
    const data = {
      LAN: { enabled: false, address: '', port: 0 },
      Groups: [],
      Mode: 'selective',
      AdvancedMode: localStorage.getItem('mockAdvancedMode') === 'true',
      DNS: { protocol: '', provider: '', route: '', fallback: false },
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
    if (location.hash === '#balance') {
      Object.assign(entries[0], {
        Scheme: 'balancer',
        Host: '',
        Port: 0,
        Label: '🇳🇱 Авто',
        Endpoints: [
          { Host: 'first.example', Port: 443, Scheme: 'vless', Transport: 'tcp' },
          { Host: 'second.example', Port: 8443, Scheme: 'vless', Transport: 'grpc' },
          { Host: '2001:db8::1', Port: 443, Scheme: 'trojan', Transport: 'tcp' },
        ],
      })
    }
    if (location.hash === '#editor') {
      entries.push({
        ...entries[0],
        ID: '2',
        Selected: false,
        Subscription: false,
        Source: 'Manual',
      })
      entries.push({ ...entries[0], ID: '3', Selected: false })
      entries.push({
        ...entries[0],
        ID: '',
        Selected: false,
        Source: 'Empty',
        SourceOnly: true,
      })
    }
    if (location.hash === '#countries') {
      entries[0].Transport = 'xhttp'
      entries[0].FinalMask = true
      for (const [ID, Label, Scheme] of [
        ['2', '🇩🇪 Frankfurt', 'hysteria2'],
        ['3', 'JP-01', 'vless'],
        ['4', '203.0.113.4:443', 'socks5'],
        ['5', 'Helsinki', 'trojan'],
        ['6', 'Unknown', 'vless'],
      ]) {
        entries.push({
          ...entries[0],
          ID,
          Label,
          Scheme,
          Transport: ID === '3' ? 'grpc' : undefined,
          FinalMask: false,
          Selected: false,
          Host: ID === '4' ? '203.0.113.4' : 'server-' + ID + '.example.org',
        })
      }
    }
    if (location.hash === '#groups') {
      data.Groups = [
        { ID: 'g', Name: 'Demo', Last: '1' },
        { ID: 'other', Name: 'Резерв', Last: '' },
      ]
      entries[0].Group = 'g'
      entries.push({
        ...entries[0],
        ID: '7',
        Label: 'Недоступная запись',
        Scheme: 'vmess',
        Host: '',
        Port: 0,
        Selected: false,
        Unsupported: true,
        Issue: 'protocol',
      })
      entries.push({
        ...entries[0],
        ID: '8',
        Label: 'Premium 02',
        Group: 'other',
        Selected: false,
        Issue: 'noFragment',
      })
      entries.push({
        ...entries[0],
        ID: '',
        Group: '',
        Source: 'EmptySource',
        SourceOnly: true,
        Selected: false,
      })
    }
    if (location.hash === '#limits') {
      for (const [id, usage] of [
        [
          'over',
          {
            HasUsed: true,
            HasTotal: true,
            HasExpiry: true,
            Used: 12,
            Total: 8,
            Expires: 100,
          },
        ],
        [
          'free',
          {
            HasUsed: true,
            HasTotal: true,
            HasExpiry: true,
            Used: 0,
            Total: 0,
            Expires: 0,
          },
        ],
        ['unknown', {}],
      ])
        entries.push({
          ...entries[0],
          ID: id,
          Source: id,
          Selected: false,
          Schedule: { Usage: usage, Updated: 1800000000 },
        })
    }
    if (location.hash === '#empty') {
      data.Entries = []
      data.Rules = []
      data.State = 'offline'
    }
    if (location.hash === '#waiting') data.State = 'waiting'
    if (location.hash === '#resume') {
      data.State = 'waiting'
      window.testPhase = 'starting'
    }
    let service = location.hash === '#upgrade' ? 'upgrade' : location.hash === '#portable' ? 'missing' : ''
    if (service) data.State = 'offline'
    data.RussiaDomains = ['.max.ru', '.oneme.ru', '.gosuslugi.ru', '.okcdn.ru', '.vk.ru', '.vk.com', '.mail.ru']
    data.Version = '1.4.2'
    data.Edition = service ? 'Portable' : 'Lab'
    const prefs = { AutoStart: false, CloseToTray: true }
    window.runtime = {
      ClipboardSetText: async (text) => { window.report = text; return true },
      Quit: () => (window.hiddenToTray = true),
      WindowMinimise: () => (window.minimized = true),
      WindowToggleMaximise: () => (window.maximized = !window.maximized),
      EventsOn: (event, fn) => {
        if (event === 'network-recovery') window.recoveryEvent = fn
        if (event === 'release-checked') window.simulateRelease = fn
        if (event === 'tray-change') {
          window.sessionConnected = () => {
            data.State = 'connected'
            fn('')
          }
          window.simulateTray = (mode) => {
            data.Mode = mode
            data.Revision = (data.Revision || 0) + 1
            fn('')
          }
        }
        return () => {}
      },
    }
    window.go = {
      main: {
        App: {
          CheckUpdate: async (force) => {
            window.forcedUpdateCheck = force
            return window.mockRelease ?? { Status: 'current', Version: '1.4.2' }
          },
          InstallUpdate: async (version) => {
            window.requestedVersion = version
            return 'invalid'
          },
          NetworkService: async () => service,
          SetupNetwork: async (action) => {
            if (window.cancelSetup) {
              window.cancelSetup = false
              throw new Error('Запрос прав администратора отменён.')
            }
            if (action === 'install' && ['missing', 'upgrade'].includes(service)) {
              data.State = service === 'upgrade' ? 'waiting' : 'disconnected'
              window.testPhase = 'starting'
              service = 'installed'
            } else if (action === 'remove' && service === 'installed' && data.State === 'disconnected') {
              service = 'missing'
              data.State = 'offline'
            } else throw Error('unexpected service action')
          },
          ExportSettings: async (lang, dark, includeCustom) => {
            window.exportCall = { lang, dark, includeCustom }
            return true
          },
          OpenSettings: async () => window.filePreview ?? null,
          ApplySettings: async (file, usePrefs) => {
            window.applyCall = {
              file: JSON.parse(JSON.stringify(file)),
              usePrefs,
            }
            data.Mode = file.mode
            if (usePrefs) Object.assign(prefs, file.preferences)
          },
          QuitApp: async () => (window.quitClick = true),
          Preferences: async () => structuredClone(prefs),
          SetPreference: async (name, enabled) => {
            prefs[name] = enabled
          },
          SetLanguage: async () => {},
          ValidateDNS: async () => {},
          SetLAN: async (settings) => {
            if (settings.address === '203.0.113.1') throw Error('Укажите частный IPv4-адрес этого ПК или 127.0.0.1.')
            data.LAN = { ...settings }
            if (data.State === 'connected') generation++
          },
          SetDNS: async (settings) => {
            data.DNS = JSON.parse(JSON.stringify(settings))
            if (data.State === 'connected') generation++
          },
          SetMode: async (mode) => {
            data.Mode = mode
            if (data.State === 'connected') generation++
          },
          SetAdvancedMode: async (enabled) => {
            if (window.failRuleSave) throw 'Сохранение не удалось'
            data.AdvancedMode = enabled
            localStorage.setItem('mockAdvancedMode', String(enabled))
          },
          Paste: async () => window.mockPaste,
          ConnectionIssue: async (edit) => (edit.Host === 'wrong' ? 'host' : ''),
          RevealConnection: async (_id, _index, field) =>
            field === 'Draft' ? 'vmess://demo' : '11111111-2222-4333-8444-555555555555',
          ConnectionFields: async (id, member) => ({
            Mode: '',
            RawOnly: id === '7',
            HasDraft: id === '7',
            Scheme: 'vless',
            Transport: 'tcp',
            ...entries[0].Endpoints?.[member],
            SNI: 'demo.example.org',
            Flow: '',
            Fingerprint: 'chrome',
            User: '',
            Password: '',
            Obfs: '',
            PublicKey: '',
            Fragments: [],
          }),
          EditConnection: async (edit) => {
            window.edited = edit
          },
          Load: async () => structuredClone(data),
          ActiveCountry: async (id) => {
            window.countryLookups ??= []
            window.countryLookups.push(id)
            return 'NL'
          },
          ChooseSiteIcon: async () => window.mockSVG ?? '',
          CheckWebsite: async (url) => {
            window.customRequest = url
            return {
              State: 'ok',
              Path: 'outside',
              Status: 200,
              Millis: 20,
              Country: '',
            }
          },
          CheckSite: async (id) => {
            window.requests ??= []
            window.requests.push(id)
            const restricted = id === 'claude'
            return {
              State: restricted ? 'restricted' : 'ok',
              Status: restricted ? 403 : 200,
              Millis: 80 + id.length * 12,
              Country:
                {
                  youtube: 'NL',
                  discord: 'NL',
                  chatgpt: 'DE',
                  netflix: 'FR',
                  spotify: 'GB',
                  cloudflare: 'NL',
                }[id] || '',
              Path: ['youtube', 'discord', 'cloudflare'].includes(id) ? 'tun' : 'outside',
            }
          },
          CheckConnection: async (ID, mode) => [
            {
              ID,
              Country: 'NL',
              Millis: mode === 'tcp' ? 18 : 42,
              Members: [135, mode === 'tcp' ? 18 : 42, -1],
              Partial: false,
            },
          ],
          CheckConnections: async (ids, mode) => {
            window.checked ??= []
            window.checked.push(...ids)
            if (window.slow) await new Promise((r) => (window.finish = r))
            return ids.map((ID) => ({
              ID,
              Country:
                mode === 'https' ? { 1: 'NL', 2: 'US', 3: 'JP', 4: '', 5: 'FI', 6: 'FR' }[ID] || '' : '',
              Millis: mode === 'tcp' ? 18 : [0, 42, 38, 95, -1, 64, 57][ID],
              ...(ID === '1' && location.hash === '#balance'
                ? {
                    Partial: true,
                    Members: [0, 42, -1],
                    ...(window.incomplete ? { Millis: -1, Members: [0, 0, -1] } : {}),
                  }
                : {}),
            }))
          },
          CancelChecks: async () => window.finish?.(),
          Revision: async () => data.Revision,
          RevealSubscriptionURL: async (name) => {
            if (name !== entries[0].Source) throw Error()
            window.urlReveals++
            return subscriptionURL
          },
          Subscription: async (name, address, original, follow, hours) => {
            if (original !== entries[0].Source) throw Error()
            if (address) subscriptionURL = address
            entries[0].Source = name
            Object.assign(entries[0].Schedule, {
              Follow: follow,
              Hours: hours,
            })
          },
          WaitPhase: async () => window.testPhase ?? 'service',
          Status: async () => data.State,
          ZapretStatus: async () => window.zapretStatus ?? { Issue: '', Legacy: false, Service: false },
          Validate: async () => {},
          SetGlobalBypass: async (settings) => {
            data.GlobalBypass = JSON.parse(JSON.stringify(settings))
          },
          Save: async (r) => {
            if (window.failRuleSave) throw 'Сохранение не удалось'
            data.Rules = JSON.parse(JSON.stringify(r))
          },
          Catalog: async (action, name, value) => {
            if (action === 'refresh') {
              if (location.hash === '#editor') {
                window.batch ??= []
                window.batch.push(name)
                if (name === 'Demo') throw 'Сервер подписки не ответил вовремя. Повторите попытку.'
                return
              }
              if (name !== entries[0].Source) throw Error()
              window.refreshed = { name, state: data.State }
              entries[0].Schedule.Updated += 3600
            }
            if (action === 'select') {
              for (const e of entries) e.Selected = e.ID === name
              if (data.State === 'connected') generation++
            }
            if (action === 'group') data.Groups = [{ ID: 'g', Name: value, Last: '1' }]
            if (action === 'move') Object.assign(entries[0], { Moved: true, Group: value })
            if (action === 'purgeGroup') {
              window.removedGroup = name
              data.Entries = entries.filter((s) => s.Group !== name)
              data.Groups = data.Groups.filter((s) => s.ID !== name)
            }
            if (action === 'ungroup') {
              data.Groups = []
              entries[0].Group = ''
            }
          },
          Control: async (action) => {
            if (action !== 'disconnect') generation++
            data.State = action === 'disconnect' ? 'disconnected' : 'connected'
          },
          Browse: async () => 'C:\\Apps\\Player\\Player.exe',
          DiagnoseNetwork: async () => {
            window.diagnosticCalls = (window.diagnosticCalls ?? 0) + 1
            return { NetworkVersion: '1.4.2', TUN: 'ok', Routes: 'ok', Driver: 'ok', Marker: 'ok', LocalDNS: 'timeout', SystemDNS: 'empty' }
          },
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
            else if (window.extraSamples > 0) {
              window.extraSamples--
              cb()
            }
          }, 5)
        : original(cb, ms)
  })
  await page.goto(new URL('./ui/dist/index.html', import.meta.url).href)
  page.setDefaultTimeout(4000)
  const button = (name) => page.getByRole('button', { name, exact: true })
  const click = async (name) => button(name).click()
  async function checkDNSAlignment() {
    await page.locator('[data-dns]').waitFor()
    const offsets = await page.locator('[data-dns]').evaluate((row) => {
      const left = (el) => el.getBoundingClientRect().left
      const title = left(row.querySelector('div b'))
      return [
        title - left(row.querySelector('small')),
        title - left(row.nextElementSibling.querySelector('b')),
      ]
    })
    assert.ok(
      offsets.every((d) => Math.abs(d) < 1),
      JSON.stringify(offsets),
    )
  }
  const shot = async (name) => {
    await page.evaluate(() => document.fonts.ready)
    assert.ok(
      await page.evaluate(
        () =>
          document.documentElement.scrollWidth <= innerWidth &&
          document.documentElement.scrollHeight <= innerHeight,
      ),
    )
    await page.screenshot({
      path: (process.env.ZAKOPW_SHOTS || '../docs') + '/desktop-' + name + '.png',
      animations: 'disabled',
    })
  }
  await page.getByText('Нидерланды', { exact: true }).waitFor()
  await page.evaluate(() => {
    window.zapretStatus = { Issue: 'missing', Legacy: false, Service: false }
    window.dispatchEvent(new Event('focus'))
  })
  await click('Проверить настройки zapret')
  await page.locator('dialog').getByText('В параметрах zapret2 нет исключения для TUN').waitFor()
  await click('Скопировать параметр')
  assert.equal(await page.evaluate(() => window.report),
    '--wf-raw-filter="(not localAddr == 172.31.254.1 and not localAddr == fd73:616b:6f70::1)"')
  await page.getByRole('status').click()
  async function setZapret(Issue, Legacy, Service) {
    await page.evaluate(report => {
      window.zapretStatus = report
      window.dispatchEvent(new Event('focus'))
    }, { Issue, Legacy, Service })
  }
  await setZapret('saved', false, true)
  await click('Исключение в настройках zapret')
  await page.locator('dialog').getByText(/Проверена сохранённая команда службы/).waitFor()
  assert.equal(await page.locator('dialog code').count(), 0)
  await page.keyboard.press('Escape')
  await setZapret('legacy', true, true)
  await click('Проверить настройки zapret')
  await page.locator('dialog').getByText(/--wf-save=filter.txt/).waitFor()
  assert.doesNotMatch(await page.locator('dialog').innerText(), /--wf-raw-filter/)
  await click('Скопировать условие')
  assert.equal(await page.evaluate(() => window.report),
    '(not localAddr == 172.31.254.1 and not localAddr == fd73:616b:6f70::1)')
  await page.getByRole('status').click()
  await setZapret('file', false, false)
  await click('Проверить настройки zapret')
  await page.locator('dialog').getByText(/Проверьте файл после @/).waitFor()
  await page.keyboard.press('Escape')
  await setZapret('changed', false, false)
  await click('Проверить настройки zapret')
  await page.locator('dialog').getByText(/Файл фильтра изменён после запуска/).waitFor()
  assert.equal(await page.locator('dialog code').count(), 0)
  await page.keyboard.press('Escape')
  await setZapret('', false, false)
  await button('Проверить настройки zapret').waitFor({ state: 'detached' })
  await page.waitForFunction(() => document.querySelector('.selectors img')?.naturalWidth > 0)
  assert.match(await page.locator('.selectors').innerText(), /Premium 01 · VLESS/)
  assert.doesNotMatch(await page.locator('.selectors').innerText(), /Амстердам/)
  assert.equal(
    await page.locator('.power').evaluate((el) => getComputedStyle(el).backgroundColor),
    'rgba(0, 0, 0, 0)',
  )
  await shot('idle')
  const pulse = (name) =>
    page.waitForFunction(
      (expected) => getComputedStyle(document.querySelector('.power'), '::before').animationName === expected,
      name,
    )
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await pulse('none')
  await click('Настройки')
  await page.locator('[data-motion=system][aria-pressed=true]').waitFor()
  await click('Включены')
  await page.reload()
  await page.locator('.power').waitFor()
  await pulse('pulse')
  await click('Настройки')
  await page.locator('[data-motion=on][aria-pressed=true]').waitFor()
  await click('Выключены')
  await page.emulateMedia({ reducedMotion: 'no-preference' })
  await click('Обзор')
  await pulse('none')
  await click('Настройки')
  await click('Системные')
  await click('Обзор')
  await pulse('pulse')
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await pulse('none')
  await click('Настройки')
  await click('Включены')
  await click('Обзор')
  for (const control of await page.locator('header .window-control:not(.quit)').all()) {
    await control.hover()
    await control.click()
    assert.equal(await control.evaluate((el) => getComputedStyle(el).backgroundColor), 'rgba(0, 0, 0, 0)')
  }
  assert.ok(await page.evaluate(() => window.minimized && window.maximized))
  const closeButton = page.locator('header .quit')
  await closeButton.hover()
  await page.waitForFunction(() => document.querySelector('header .quit').classList.contains('hovered'))
  await closeButton.click()
  assert.equal(await page.evaluate(() => window.hiddenToTray), true)
  assert.equal(await closeButton.evaluate((el) => getComputedStyle(el).backgroundColor), 'rgba(0, 0, 0, 0)')
  await page.mouse.move(10, 10)
  await closeButton.hover()
  assert.equal(await closeButton.evaluate((el) => el.classList.contains('hovered')), true)
  await page.evaluate(() => window.dispatchEvent(new Event('blur')))
  assert.equal(await closeButton.evaluate((el) => el.classList.contains('hovered')), false)
  assert.equal(await page.evaluate(() => window.trafficCalls), 0)
  await click('Подписки')
  await page.getByText(/Осталось 3 ГиБ \/ 4 ГиБ · До/).waitFor()
  assert.equal(await page.locator('.usage progress').evaluate((el) => el.position), 0.25)
  await shot('usage')
  await page.evaluate(
    () =>
      (window.mockPaste = {
        Text: 'https://demo.example.org/feed',
        Subscription: true,
      }),
  )
  await page.locator('[data-paste]').click()
  assert.equal(await page.locator('dialog input').first().inputValue(), 'Subscription-1')
  assert.equal(await page.locator('dialog textarea').inputValue(), 'https://demo.example.org/feed')
  await page.keyboard.press('Escape')
  await click('Добавить подписку')
  await page.locator('[data-follow]').check()
  await page.getByText('Если сервер не укажет интервал, обновляйте вручную.').waitFor()
  await page.locator('[data-group-auto]').check()
  assert.ok(await page.locator('dialog .group-choice .trigger').isDisabled())
  await shot('subscription')
  await page.keyboard.press('Escape')
  await click('Изменить подписку')
  const urlInput = page.locator('[data-subscription-url]')
  const revealURL = page.locator('[data-reveal=SubscriptionURL]')
  assert.equal(await urlInput.inputValue(), '')
  assert.equal(await page.evaluate(() => window.urlReveals), 0)
  await revealURL.click()
  assert.equal(await urlInput.inputValue(), 'https://demo.example.org/feed')
  await revealURL.click()
  assert.equal(await urlInput.inputValue(), '')
  await page.locator('[data-source-name]').fill('Моя подписка')
  await page.locator('[data-follow]').check()
  await page.getByText('12 ч', { exact: true }).waitFor()
  assert.equal(await page.locator('[data-follow]').evaluate((el) => getComputedStyle(el).borderRadius), '6px')
  await click('Сохранить')
  await page.getByText(/Интервал от сервера · 12 ч/).waitFor()
  await page.getByText('Моя подписка', { exact: true }).waitFor()
  await page.getByRole('status').click()
  const updated = page.locator('[data-updated]')
  const before = await updated.innerText()
  assert.match(before, /Последнее обновление.*\d\d:\d\d/)
  await click('Обновить')
  await page.getByText('Подписка обновлена', { exact: true }).waitFor()
  assert.notEqual(await updated.innerText(), before)
  await page.getByRole('status').click()
  await click('Изменить подписку')
  await revealURL.click()
  assert.equal(await urlInput.inputValue(), 'https://demo.example.org/feed')
  await urlInput.fill('https://demo.example.org/new')
  await revealURL.click()
  assert.equal(await urlInput.getAttribute('type'), 'password')
  await page.locator('[data-follow]').uncheck()
  await page.getByRole('spinbutton').fill('6')
  await click('Сохранить')
  await page.getByText(/Интервал · 6 ч/).waitFor()
  await page.getByRole('status').click()
  await click('Изменить подписку')
  assert.equal(await urlInput.inputValue(), '')
  await revealURL.click()
  assert.equal(await urlInput.inputValue(), 'https://demo.example.org/new')
  await page.keyboard.press('Escape')
  await click('Обзор')
  await click('Подключиться')
  await page.getByRole('status').click()
  await page.waitForTimeout(650)
  assert.ok(
    await page
      .locator('.hero.active .beam')
      .first()
      .evaluate((el) => getComputedStyle(el).animationName === 'flow'),
  )
  await shot('overview')
  assert.equal(await page.locator('.waves').evaluate((el) => getComputedStyle(el).animationName), 'drift')
  await click('Настройки')
  await click('Системные')
  await click('Обзор')
  assert.equal(await page.locator('.waves').evaluate((el) => getComputedStyle(el).animationName), 'none')
  await page.emulateMedia({ reducedMotion: 'no-preference' })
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
  assert.deepEqual(await page.evaluate(() => window.countryLookups), ['1'])
  await click('Тесты')
  await page.locator('[data-site=youtube] [data-run]').click()
  await page.locator('[data-site=youtube] [data-result=ok]').waitFor()
  assert.deepEqual(await page.evaluate(() => window.requests), ['youtube'])
  await click('Проверить все')
  await page.locator('[data-site=claude] [data-result=restricted]').waitFor()
  assert.equal(await page.locator('[data-site] [data-result=ok]').count(), 8)
  assert.deepEqual(
    await page
      .locator('.site-symbol i')
      .evaluateAll((nodes) => nodes.map((el) => getComputedStyle(el).maskImage !== 'none')),
    [true, true, true, true],
  )
  await shot('sites')
  await page.setViewportSize({ width: 1120, height: 744 })
  await shot('sites-wide')
  await click('Журнал')
  await click('Сводка')
  const journal = await page.locator('.view .scroll.panel').innerText()
  assert.match(journal, /Тест сайта #\d+ · Доступен · Через TUN · HTTP 200/)
  assert.match(journal, /Ограничение · Вне клиента · HTTP 403/)
  assert.doesNotMatch(journal, /youtube|claude/i)
  await shot('journal')
  const detailed = page.getByRole('switch', { name: 'Расширенный журнал' })
  assert.equal(await detailed.getAttribute('aria-checked'), 'false')
  await page.evaluate(() => window.recoveryEvent({ Kind: 'lost', Failure: '' }))
  assert.doesNotMatch(await page.locator('.journal-list').innerText(), /сетевой выход/)
  await detailed.click()
  await page.evaluate(() => {
    window.recoveryEvent({ Kind: 'reload', Failure: 'Не удалось применить правила DNS в Windows.' })
    window.recoveryEvent({ Kind: 'connect', Failure: '' })
  })
  await page.getByText('Автоматическое подключение · Успешно').waitFor()
  assert.equal(await detailed.getAttribute('aria-checked'), 'true')
  assert.equal(await page.evaluate(() => window.diagnosticCalls), undefined)
  await page.evaluate(() => { window.extraSamples = 10 })
  await page.getByText(/Сеанс Xray #/).first().waitFor()
  await page.getByText(/Трафик TUN через прокси/).first().waitFor()
  await page.evaluate(() => window.go.main.App.Control('reload'))
  await page.evaluate(() => { window.extraSamples = 1 })
  await page.getByText(/Новый сеанс Xray #/).first().waitFor()
  await click('Проверить сеть')
  await page.getByText('Запрос через DNS клиента · Тайм-аут').waitFor()
  await page.getByText('Запрос через системный DNS · Нет адресов в ответе').waitFor()
  await page.getByText(/HTTPS через основное подключение · Успешно/).waitFor()
  assert.equal(await page.evaluate(() => window.diagnosticCalls), 1)
  await page.setViewportSize({ width: 940, height: 650 })
  await shot('journal-details')
  await click('Скопировать диагностику')
  const report = await page.evaluate(() => window.report)
  assert.match(report, /Перезапуск после изменения сети или пробуждения · Проверка не пройдена/)
  assert.match(report, /Не удалось применить правила DNS в Windows/)
  assert.match(report, /zakopW 1\.4\.2 · Network 1\.4\.2/)
  assert.match(report, /Запрос через DNS клиента · Тайм-аут/)
  assert.doesNotMatch(report, /https?:|\.exe|example\.|Premium|youtube|claude/i)
  await page.getByRole('status').click()
  await detailed.click()
  assert.equal(await button('Проверить сеть').count(), 0)
  await page.evaluate(() => { delete window.checked })
  await page.setViewportSize({ width: 940, height: 650 })
  await click('Настройки')
  await checkDNSAlignment()
  assert.equal(await page.locator('[data-setting=AutoConnect]').count(), 0)
  await shot('settings-ru')
  const lan = page.locator('[data-lan]')
  await lan.getByText('Разрешить подключения из LAN', { exact: true }).waitFor()
  await lan.click()
  await page.getByRole('heading', { name: 'Разрешить подключения из LAN' }).waitFor()
  await page.locator('[data-lan-enable][aria-checked=false]').click()
  await page.getByText(/Активные соединения TUN прервутся/).waitFor()
  assert.equal(await page.locator('[data-lan-port]').inputValue(), '10808')
  assert.equal(await page.locator('[data-lan-address]').count(), 0)
  await shot('lan-default')
  await page.locator('dialog .primary').click()
  await lan.getByText('Порт 10808').waitFor()
  assert.deepEqual(await page.evaluate(async () => (await window.go.main.App.Load()).LAN), {
    enabled: true, address: '0.0.0.0', port: 10808,
  })
  await page.getByRole('status').click()
  await lan.click()
  await page.locator('[data-lan-single]').check()
  await page.locator('[data-lan-address]').fill('203.0.113.1')
  await page.locator('dialog .primary').click()
  await page.locator('dialog [role=alert]').filter({ hasText: 'частный IPv4' }).waitFor()
  await page.locator('[data-lan-address]').fill('172.24.16.1')
  await page.locator('[data-lan-port]').fill('10818')
  await page.locator('dialog .primary').click()
  await lan.getByText('172.24.16.1:10818').waitFor()
  await page.getByRole('status').click()
  await lan.click()
  await shot('lan')
  await page.locator('[data-lan-enable][aria-checked=true]').click()
  await page.locator('dialog .primary').click()
  await lan.getByText('Выкл.').waitFor()
  await page.getByRole('status').click()
  await lan.click()
  await page.locator('[data-lan-enable]').click()
  assert.equal(await page.locator('[data-lan-address]').inputValue(), '172.24.16.1')
  assert.equal(await page.locator('[data-lan-port]').inputValue(), '10818')
  await page.keyboard.press('Escape')
  await page.locator('[data-dns]').click()
  await page.locator('[data-protocol=tls]').click()
  await page.getByText(/системные запросы Windows всех приложений/).waitFor()
  await page.locator('[data-dns-primary] .trigger').click()
  await page.locator('[data-value=google]').click()
  await page.locator('[data-fallback]').click()
  await page.getByText(/Активные соединения TUN прервутся/).waitFor()
  await shot('dns')
  await page.locator('[data-dns-add]').click()
  await page.locator('[data-dns-name]').fill('Мой DNS')
  await page.locator('[data-dns-address]').fill('dns.example.org:853')
  await page.locator('[data-dns-ip]').fill('203.0.113.53')
  await shot('dns-new')
  await page.locator('dialog .primary').click()
  await page.locator('[data-dns-edit]').click()
  await page.locator('[data-dns-name]').fill('Домашний DNS')
  await page.locator('dialog .primary').click()
  await page.locator('[data-dns-primary] .trigger').click()
  await page.locator('[data-value=google]').click()
  await page.locator('[data-dns-reserve] .trigger').click()
  await page.locator('[data-dns-reserve] [data-value="custom:Домашний DNS"]').click()
  await page.locator('[data-dns-reserve] [role=listbox]').waitFor({ state: 'hidden' })
  await shot('dns-reserve')
  await page.locator('dialog .primary').click()
  await page.getByText('Google · DoT').waitFor()
  await page.locator('[data-dns]').click()
  assert.equal(await page.locator('[data-fallback]').getAttribute('aria-checked'), 'true')
  assert.match(await page.locator('[data-dns-reserve] .trigger').innerText(), /Домашний DNS/)
  await page.locator('[data-dns-primary] .trigger').click()
  await page.locator('[data-dns-primary] [data-value="custom:Домашний DNS"]').click()
  await page.locator('[data-dns-edit]').click()
  await page.locator('[data-dns-delete]').click()
  await page.locator('[data-path=direct]').click()
  await page.getByText(/системные запросы Windows всех приложений/).waitFor()
  await page.locator('[data-protocol=system]').click()
  assert.equal(await page.getByText(/системные запросы Windows всех приложений/).count(), 0)
  assert.equal(await page.locator('[data-dns-primary]').count(), 0)
  await page.keyboard.press('Escape')
  await page.getByText('Google · DoT').waitFor()
  await page.locator('[data-settings-export]').click()
  assert.equal(await page.locator('[data-export-dns]').isChecked(), false)
  await shot('export')
  await page.locator('[data-export-dns]').check()
  await page.locator('dialog .primary').click()
  await page.getByRole('status').click()
  assert.deepEqual(await page.evaluate(() => window.exportCall), {
    lang: 'ru',
    dark: true,
    includeCustom: true,
  })
  await page.locator('[data-settings-import]').click()
  assert.equal(await page.locator('dialog[open]').count(), 0)
  await page.evaluate(
    () =>
      (window.filePreview = {
        mode: 'selective',
        language: 'ru',
        dark: true,
        rules: [{}, {}],
        preferences: { AutoStart: true, CloseToTray: true },
      }),
  )
  await page.locator('[data-settings-import]').click()
  await page.getByText('Сохранить текущие', { exact: true }).waitFor()
  await page.locator('[data-apply-prefs]').check()
  await shot('import')
  await page.keyboard.press('Escape')
  assert.equal(await page.evaluate(() => window.applyCall), undefined)
  await page.locator('[data-settings-import]').click()
  assert.equal(await page.locator('[data-apply-prefs]').isChecked(), false)
  await page.locator('dialog .primary').click()
  await page.getByRole('status').click()
  assert.equal(await page.evaluate(() => window.applyCall.usePrefs), false)
  await page.locator('[data-exit]').click()
  await page.keyboard.press('Escape')
  assert.equal(await page.evaluate(() => window.quitClick), undefined)
  await click('Обзор')
  for (const [m, caption] of [
    ['global', 'Глобальный'],
    ['selective', 'Выборочный'],
  ]) {
    await page.evaluate((next) => window.simulateTray(next), m)
    await page.locator('[data-routing] b').filter({ hasText: caption }).waitFor()
  }
  for (const mode of ['global', 'selective']) {
    await page.locator('[data-routing]').click()
    const option = page.locator('[data-mode="' + mode + '"]')
    await option.click()
    assert.equal(await option.getAttribute('aria-pressed'), 'true')
    await page.getByText(/Активные соединения TUN прервутся/).waitFor()
    if (mode === 'global') await shot('mode')
    await page.locator('dialog .primary').click()
    await page.locator('dialog').waitFor({ state: 'hidden' })
    assert.equal(
      await page.locator('[data-routing] b').innerText(),
      mode === 'global' ? 'Глобальный' : 'Выборочный',
    )
    await page.getByRole('status').click()
    await click('Правила')
    const notice = page.locator('.rules > small[data-rule-notice]')
    const extraWidth = await page.locator('.rules .toolbar .tabs').evaluate((tabs) => {
      const last = tabs.lastElementChild.getBoundingClientRect()
      return tabs.getBoundingClientRect().right - last.right - parseFloat(getComputedStyle(tabs).paddingRight)
    })
    assert.ok(Math.abs(extraWidth) < 1, 'Rule tabs should end at the last button')
    assert.ok(await notice.isVisible())
    assert.match(await notice.innerText(), /При применении правил/)
    if (mode === 'global') {
      const fixed = page.locator('[data-russia]')
      const toggle = fixed.getByRole('switch')
      assert.equal(await fixed.locator('button').count(), 1)
      assert.equal(await toggle.getAttribute('aria-checked'), 'true')
      await toggle.click()
      assert.equal(await toggle.getAttribute('aria-checked'), 'false')
      await click('Добавить правило')
      await page.locator('dialog input').fill('Direct test')
      await page.locator('#domains').fill('domain:example.org')
      assert.equal(await button('Действие').count(), 0)
      await page.locator('dialog .primary').click()
      await page.locator('dialog').waitFor({ state: 'hidden' })
      assert.match(await page.locator('.ruleName b').first().innerText(), /^РФ/)
      assert.match(await fixed.innerText(), /\.max\.ru, \.oneme\.ru, \.gosuslugi\.ru, \.okcdn\.ru, \.vk\.ru, \.vk\.com, \.mail\.ru/)
      assert.equal(await page.locator('.ruleName b').last().innerText(), 'Direct test')
      assert.equal(await button('Выше').first().isDisabled(), true)
      assert.equal(await toggle.getAttribute('aria-checked'), 'false')
      await toggle.click()
      await shot('global-rules')
    }
    if (mode === 'selective') await shot('rules-dark')
    await click('Обзор')
  }
  await click('Отключиться')
  await page.getByText('Нет активного подключения').waitFor()
  assert.equal(await page.locator('.chart g path[fill=none]').first().getAttribute('d'), '')
  await page.getByRole('status').click()
  await click('Светлая тема')
  await page.setViewportSize({ width: 1120, height: 744 })
  await click('Правила')
  const plainNotice = page.locator('.rules > small[data-rule-notice]')
  assert.equal(await plainNotice.innerText(), 'При применении правил активные соединения TUN прервутся.')
  assert.equal(await plainNotice.evaluate((el) => getComputedStyle(el).backgroundColor), 'rgba(0, 0, 0, 0)')
  const cloudflare = page.getByRole('switch', { name: 'Cloudflare' })
  assert.equal(await cloudflare.getAttribute('aria-checked'), 'true')
  await page.evaluate(() => (window.failRuleSave = true))
  await cloudflare.click()
  await page.getByText('Сохранение не удалось', { exact: true }).first().waitFor()
  assert.equal(await cloudflare.getAttribute('aria-checked'), 'true')
  await page.evaluate(() => (window.failRuleSave = false))
  await cloudflare.click()
  assert.equal(await cloudflare.getAttribute('aria-checked'), 'false')
  await page.getByText('Правила сохранены', { exact: true }).waitFor({ state: 'hidden' })
  await shot('rules')
  await button('Ниже').first().click()
  assert.equal(await page.locator('.ruleName b').first().innerText(), 'Discord и браузер')
  assert.equal(await page.evaluate(async () => (await window.go.main.App.Load()).Rules[1].disabled), true)
  await cloudflare.click()
  assert.equal(await cloudflare.getAttribute('aria-checked'), 'true')
  await button('Изменить').first().click()
  assert.equal(await button('Подключение').count(), 0)
  await page.keyboard.press('Escape')
  await click('Настройки')
  const advanced = page.getByRole('switch', { name: 'Расширенный режим' })
  assert.equal(await advanced.getAttribute('aria-checked'), 'false')
  await page.evaluate(() => (window.failRuleSave = true))
  await advanced.click()
  await page.locator('.toast', { hasText: 'Сохранение не удалось' }).waitFor()
  assert.equal(await advanced.getAttribute('aria-checked'), 'false')
  await page.locator('.toast').click()
  await page.evaluate(() => (window.failRuleSave = false))
  await advanced.click()
  await click('Правила')
  await button('Изменить').first().click()
  assert.equal(await button('Подключение').innerText(), 'Основное')
  const pickedFlag = button('Подключение').locator('img.country-flag')
  const mainFlag = await pickedFlag.getAttribute('src')
  assert.ok(mainFlag)
  await click('Подключение')
  await page.getByRole('option', { name: /Premium 01.*VLESS/ }).click()
  assert.equal(await pickedFlag.getAttribute('src'), mainFlag)
  await click('Готово')
  assert.equal(await page.evaluate(async () => (await window.go.main.App.Load()).Rules[0].connection), '1')
  assert.match(await page.locator('.rule-target').first().innerText(), /Premium 01/)
  assert.equal(await page.locator('.rule-target img').first().getAttribute('src'), mainFlag)
  await click('Журнал')
  await page.getByText(/Правило 1 · Прокси · EXE/).first().waitFor()
  await click('Настройки')
  await advanced.click()
  await click('Правила')
  assert.equal(await page.locator('.rule-target').count(), 0)
  await button('Изменить').first().click()
  assert.equal(await button('Подключение').count(), 0)
  await page.locator('#domains').fill('.discord.com\n.discord.gg\n.discord.media\n//paused')
  await click('Готово')
  assert.equal(await page.evaluate(async () => (await window.go.main.App.Load()).Rules[0].connection), '1')
  await click('Настройки')
  await advanced.click()
  await click('Правила')
  assert.match(await page.locator('.rule-target').first().innerText(), /Premium 01/)
  await button('Изменить').first().click()
  assert.match(await button('Подключение').innerText(), /Premium 01/)
  await click('Подключение')
  await page.getByRole('option', { name: 'Основное' }).click()
  await click('Готово')
  assert.equal(await page.evaluate(async () => (await window.go.main.App.Load()).Rules[0].connection), undefined)
  await button('Изменить').first().click()
  await page.locator('#domains').fill('goog\nequal:google.com')
  await page.locator('.scopeNotice').waitFor()
  await page.locator('#excludedDomains').fill('equal:mail.google.com\nstarts:ads.')
  await page.locator('#processBypass').fill('domain:example.org\n203.0.113.0/24\n// example.net')
  await click('Готово')
  await button('Изменить').first().click()
  assert.equal(await page.locator('#processBypass').inputValue(), 'domain:example.org\n203.0.113.0/24\n// example.net')
  await shot('editor')
  await page.setViewportSize({ width: 940, height: 650 })
  assert.ok(await page.locator('dialog[open]').evaluate((el) => el.scrollHeight <= el.clientHeight + 1))
  await page.setViewportSize({ width: 1120, height: 744 })
  await click('Действие')
  await page.getByRole('option', { name: 'Блокировка' }).waitFor()
  await page.keyboard.press('Escape')
  await page.keyboard.press('Escape')
  await click('Добавить правило')
  await page.locator('dialog input').fill('Видеосвязь')
  await page.locator('#excludedDomains').fill('starts:ads.\nSTARTS:ads.\nequal:mail.b.example.org')
  await page.locator('dialog .primary').click()
  await page.getByText('Для исключений заполните поле «Домены».').waitFor()
  await page.locator('#domains').fill('  // a.example.org\n//keyword:paused, .b.example.org')
  await page.locator('.scopeNotice').waitFor({ state: 'hidden' })
  await page.locator('#prefixes').fill('203.0.113.2, 203.0.113.7')
  await page.locator('#processes').fill('Zoom.exe, Discord.exe')
  await click('Выбрать EXE')
  await click('Подключение')
  await page.getByRole('option', { name: /Premium 01.*VLESS/ }).click()
  await click('Действие')
  await page.getByRole('option', { name: 'Блокировка' }).click()
  assert.equal(await button('Подключение').count(), 0)
  await page.locator('dialog .primary').click()
  await page.locator('dialog[open]').waitFor({ state: 'hidden' })
  assert.equal(await page.locator('.rules .actions, .rules .explain').count(), 0)
  const saved = await page.evaluate(async () => (await window.go.main.App.Load()).Rules)
  assert.equal(saved[0].name, 'Discord и браузер')
  assert.equal(saved[3].processes.length, 3)
  assert.equal(saved[3].prefixes.length, 2)
  assert.deepEqual(saved[3].domains, ['// a.example.org', '//keyword:paused', '.b.example.org'])
  assert.match(await page.locator('.ruleName').last().innerText(), /Домены · 1\/3/)
  assert.deepEqual(saved[3].excludedDomains, ['starts:ads.', 'equal:mail.b.example.org'])
  assert.equal(saved[3].action, 'block')
  assert.equal(saved[3].connection, undefined)
  await page.getByText('Правила сохранены', { exact: true }).waitFor()
  await page.getByRole('switch', { name: 'Видеосвязь' }).click()
  await button('Изменить').last().click()
  assert.equal(await page.locator('#domains').inputValue(), '// a.example.org\n//keyword:paused\n.b.example.org')
  await page.locator('#domains').fill('a.example.org\n//keyword:paused\n.b.example.org')
  await page.locator('.scopeNotice').waitFor()
  assert.equal(await page.locator('#excludedDomains').inputValue(), 'starts:ads.\nequal:mail.b.example.org')
  await page.locator('dialog input').fill('Изменено')
  await click('Готово')
  assert.equal(
    await page.evaluate(async () => (await window.go.main.App.Load()).Rules.at(-1).name),
    'Изменено',
  )
  assert.equal(await page.getByRole('switch', { name: 'Изменено' }).getAttribute('aria-checked'), 'false')
  assert.match(await page.locator('.ruleName').last().innerText(), /Домены · 2\/3/)
  await page.locator('.rule .tools').last().locator('button').last().click()
  await page.locator('dialog .primary').click()
  assert.equal(await page.evaluate(async () => (await window.go.main.App.Load()).Rules.length), 3)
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
  await page.evaluate(
    () =>
      (window.mockPaste = {
        Text: 'socks5://203.0.113.1:1080',
        Subscription: false,
      }),
  )
  await page.keyboard.press('Control+v')
  assert.equal(await page.locator('dialog input').first().inputValue(), 'Manual-1')
  assert.equal(await page.locator('dialog textarea').inputValue(), 'socks5://203.0.113.1:1080')
  await page.keyboard.press('Escape')
  await page.locator('[data-edit]').click()
  await page.locator('[data-overwrite]').waitFor()
  assert.equal(await page.locator('[data-copy]').count(), 0)
  await page.locator('[data-host]').fill('changed.example.org')
  await shot('subscription-entry')
  await page.locator('dialog input[type=checkbox]').check()
  await page.locator('[data-replacement]').fill('socks5://203.0.113.8:8080')
  await page.locator('dialog .primary').click()
  await page.getByRole('status').click()
  assert.equal(await page.evaluate(() => window.edited.Replacement), 'socks5://203.0.113.8:8080')
  await click('Создать группу')
  await page.locator('dialog input').fill('Европа')
  await page.locator('dialog .primary').click()
  await page.locator('[data-move]').click()
  await page.locator('dialog .trigger').click()
  await page.locator('dialog [data-value=g]').click()
  await page.locator('dialog .primary').click()
  await page.locator('.timing').click()
  await page.getByText('42 мс', { exact: true }).waitFor()
  await click('Фильтр по группе')
  await page.locator('[data-value=g]').click()
  await page.getByRole('status').click()
  await page.locator('[data-fold=g]').click()
  await page.locator('.server').waitFor({ state: 'detached' })
  await page.locator('[data-fold=g]').click()
  await page.locator('[data-rename-group]').click()
  await page.locator('dialog input').fill('Запад')
  await page.locator('dialog .primary').click()
  await page.locator('[data-fold=g]').filter({ hasText: 'Запад' }).waitFor()
  await page.getByRole('status').click()
  await shot('connections')
  await click('Удалить группу')
  await page.locator('dialog .primary').click()
  await page.getByText('Все подключения', { exact: true }).waitFor()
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
  await page.goto(new URL('./ui/dist/index.html#countries', import.meta.url).href)
  await page.reload()
  await click('Тёмная тема')
  await click('Правила')
  await button('Изменить').nth(1).click()
  await click('Подключение')
  const choices = page.locator('.rule-connection [role=option]')
  await page.waitForFunction(() => {
    const flags = [...document.querySelectorAll('.rule-connection [role=option] img')]
    return flags.length === 5 && flags.every((flag) => flag.naturalWidth > 0)
  })
  assert.equal(await choices.locator('svg:first-child').count(), 2)
  const german = choices.filter({ hasText: 'Германия' })
  const germanFlag = await german.locator('img').getAttribute('src')
  assert.notEqual(germanFlag, mainFlag)
  await shot('rule-connections')
  await german.click()
  assert.equal(await pickedFlag.getAttribute('src'), germanFlag)
  await page.keyboard.press('Escape')
  await click('Светлая тема')
  await click('Подключения')
  await page.locator('[data-entry="5"] [data-country=FI]').waitFor()
  assert.equal(await page.locator('[data-entry="2"] [data-country=DE]').getAttribute('src'), germanFlag)
  assert.equal(await page.locator('[data-unknown]').count(), 2)
  assert.equal(await page.locator('[data-entry="3"] b').innerText(), 'JP-01')
  assert.match(await page.locator('[data-entry="1"]').innerText(), /VLESS · XHTTP · FinalMask/)
  assert.match(await page.locator('[data-entry="3"]').innerText(), /VLESS · gRPC/)
  assert.equal(await page.locator('[data-entry="2"] b').innerText(), 'Demo · 2')
  assert.doesNotMatch(await page.locator('body').innerText(), /Амстердам|Frankfurt|Helsinki/)
  const masked = page.locator('[data-entry="4"]')
  assert.doesNotMatch(await masked.innerText(), /203\.0\.113\.4/)
  // Sample layout, including collapse, instead of checking only the final text.
  const checkResize = async (container, trigger, expands) => {
    const heights = await container.evaluate(async (box, selector) => {
      const frame = () => new Promise((r) => requestAnimationFrame(r))
      const samples = [box.offsetHeight]
      box.querySelector(selector).click()
      const start = performance.now()
      do {
        await frame()
        samples.push(box.offsetHeight)
      } while (performance.now() - start < 550)
      return samples
    }, trigger)
    assert.ok(new Set(heights).size >= 3, 'Expected intermediate heights for ' + trigger + ': ' + heights)
    assert.equal(heights.at(-1) > heights[0], expands)
  }
  await checkResize(masked, '[data-address]', true)
  assert.equal(await masked.locator('.endpoint').innerText(), '203.0.113.4:443')
  await checkResize(masked, '[data-address]', false)
  await page.locator('.endpoint').waitFor({ state: 'detached' })
  await page.locator('.search input').fill('Frankfurt')
  await click('Проверить список')
  await page.getByText('38 мс').waitFor()
  assert.deepEqual(await page.evaluate(() => window.checked), ['2'])
  await page.locator('.search input').fill('')
  await page.evaluate(() => {
    window.slow = true
  })
  await click('Проверить список')
  await page.waitForFunction(() => !!window.finish)
  await click('Остановить проверку')
  await page.evaluate(() => {
    window.slow = false
  })
  await click('Проверить список')
  await page.getByText('57 мс').waitFor()
  await click('Сначала быстрые')
  const ids = () => page.locator('.server').evaluateAll((nodes) => nodes.map((el) => el.dataset.entry))
  assert.deepEqual(await ids(), ['2', '1', '6', '5', '3', '4'])
  await page.locator('[data-entry="6"] [data-country=FR]').waitFor()
  await page.waitForFunction(() =>
    Array.from(document.querySelectorAll('.server img')).every((el) => el.naturalWidth > 0),
  )
  await shot('countries')
  await click('Порядок источника')
  await click('Способ проверки')
  await page.locator('[data-value=tcp]').click()
  assert.ok(await page.locator('[data-entry="2"] .timing').isDisabled())
  await page.locator('[data-entry="1"] .timing').click()
  await page.getByText('18 мс').waitFor()
  await click('Настройки')
  await click('English')
  await click('Connections')
  await page.getByText('Germany', { exact: true }).waitFor()
  await page.setViewportSize({ width: 940, height: 650 })
  await shot('countries-en')
  await page.reload()
  await click('Connections')
  await page.locator('[data-entry="6"] [data-country=FR]').waitFor()
  await page.locator('[data-entry="2"] [data-country=DE]').waitFor()
  assert.equal(await page.evaluate(() => JSON.parse(localStorage.getItem('exit-countries'))['2']), undefined)
  await page.locator('[data-entry="2"] [data-select]').click()
  await click('Overview')
  await page.locator('.power').click()
  await page.locator('.power.online').waitFor()
  await page.getByText('Germany', { exact: true }).waitFor()
  assert.equal(await page.evaluate(() => window.countryLookups), undefined)
  await click('Tests')
  await click('Test all')
  await page.locator('[data-site=cloudflare] [data-result=ok]').waitFor()
  await shot('sites-en')
  await page.goto(new URL('./ui/dist/index.html#limits', import.meta.url).href)
  await page.reload()
  await click('Subscriptions')
  await page.getByText(/Remaining 0 B \/ 8 B · Expired/).waitFor()
  const unlimited = page.getByText('Unlimited · Used 0 B · No expiry')
  const usageTip = page.getByRole('tooltip').filter({ hasText: /As of .*\d\d:\d\d/ })
  await page.evaluate(() => document.fonts.ready)
  await unlimited.hover()
  try {
    await usageTip.waitFor({ timeout: 2000 })
  } catch (error) {
    if (error.name !== 'TimeoutError') throw error
    // Scrolling can cancel the delayed tooltip. Re-enter to trigger a fresh pointerover.
    await page.mouse.move(10, 10)
    await unlimited.hover()
    await usageTip.waitFor({ timeout: 2000 })
  }
  assert.equal(await page.locator('.usage').count(), 3)
  assert.equal(await page.locator('.usage progress').count(), 2)
  assert.equal(
    await page
      .locator('.usage progress')
      .last()
      .evaluate((el) => el.position),
    1,
  )
  await page.evaluate(() => (window.mockPaste = { Text: '', Subscription: false }))
  await page.locator('[data-paste]').click()
  await page.getByText(/Copy an HTTPS subscription URL/).waitFor()
  assert.equal(await page.locator('dialog[open]').count(), 0)
  await click('Settings')
  await click('Русский')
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
  assert.equal(await page.evaluate(async () => (await window.go.main.App.Load()).Rules.length), 1)
  await page.getByText('Не выбрано подключение').waitFor()
  assert.equal(await page.locator('html').getAttribute('lang'), 'ru')
  await click('Настройки')
  await click('English')
  await checkDNSAlignment()
  await page.locator('.toast').waitFor({ state: 'hidden' })
  await shot('settings-en')
  await page.getByRole('group', { name: 'Animations' }).getByRole('button', { name: 'System', pressed: true }).waitFor()
  await lan.getByText('Allow connections from LAN', { exact: true }).waitFor()
  await lan.click()
  await page.getByRole('switch', { name: 'Allow connections from LAN' }).click()
  await page.getByText(/listens on all interfaces/).waitFor()
  await page.keyboard.press('Escape')
  await page.locator('[data-dns]').click()
  await page.getByText(/through the proxy to Google over HTTPS/).waitFor()
  await page.locator('[data-protocol=https]').click()
  await page.getByText(/Windows DNS queries for all apps/).waitFor()
  await page.locator('dialog .primary').click()
  await page.getByText('Cloudflare · DoH').waitFor()
  for (const [key, initial] of [
    ['AutoStart', false],
    ['CloseToTray', true],
  ]) {
    const button = page.locator('[data-setting="' + key + '"]')
    assert.equal(await button.getAttribute('aria-checked'), String(initial))
    await button.click()
    await page.locator('[data-setting="' + key + '"][aria-checked="' + !initial + '"]').waitFor()
  }
  await click('Log')
  await page.getByText('Interface started').waitFor()
  await click('Summary')
  await page.getByText(/Selective · DNS/).first().waitFor()
  await click('Overview')
  await page.getByText('No connection selected').waitFor()
  await page.reload()
  await shot('empty-en')
  await click('Rules')
  assert.equal(
    await page.locator('[data-rule-notice]').innerText(),
    'Applying rules will interrupt active TUN connections.',
  )
  await click('Add rule')
  await button('Connection').waitFor()
  await click('Action')
  await page.getByRole('option', { name: 'Direct' }).click()
  await page.locator('dialog .primary').click()
  await page.getByText('Add at least one condition.', { exact: true }).waitFor()
  await page.keyboard.press('Escape')
  await click('Settings')
  await page.evaluate(
    () =>
      (window.filePreview = {
        mode: 'global',
        language: 'ru',
        dark: true,
        rules: [],
        dns: { protocol: 'https', provider: 'google' },
        preferences: { AutoStart: true, CloseToTray: true },
      }),
  )
  await page.locator('[data-settings-import]').click()
  await page.getByText('Google · DoH', { exact: true }).waitFor()
  await page.locator('[data-apply-prefs]').check()
  await page.locator('dialog .primary').click()
  await page.getByText('Настройки импортированы', { exact: true }).waitFor()
  assert.equal(await page.evaluate(() => window.applyCall.usePrefs), true)
  await page.locator('.shell.dark [data-setting=AutoStart][aria-checked=true]').waitFor()
  await page.getByRole('status').click()
  await page.locator('[data-exit]').click()
  await page.locator('dialog .primary').click()
  await page.waitForFunction(() => window.quitClick)
  await click('Обзор')
  await page.locator('[data-routing] b').filter({ hasText: 'Глобальный' }).waitFor()
  await page.goto(new URL('./ui/dist/index.html#resume', import.meta.url).href)
  await page.reload()
  await page.locator('.hero.pending h2').filter({ hasText: 'Подключение…' }).waitFor()
  assert.ok(await button('Отменить подключение').isEnabled())
  assert.equal(await page.locator('.power.online').count(), 0)
  await page.evaluate(() => window.sessionConnected())
  await page.locator('.hero.active h2').filter({ hasText: 'Подключено' }).waitFor()
  assert.ok(await button('Отключиться').isEnabled())
  await click('Отключиться')
  await page.locator('.hero h2').filter({ hasText: 'Отключено' }).waitFor()
  await page.evaluate(async () => {
    await window.go.main.App.Control('connect')
    window.dispatchEvent(new Event('focus'))
  })
  await page.locator('.hero.active h2').filter({ hasText: 'Подключено' }).waitFor({ timeout: 1500 })
  await page.goto(new URL('./ui/dist/index.html#waiting', import.meta.url).href)
  await page.reload()
  await page.locator('.hero p').filter({ hasText: 'Ждём ответа службы' }).waitFor()
  for (const [phase, text] of [
    ['network', 'Ждём сеть'],
    ['refresh', 'обновления подписок'],
    ['retry', 'Повторим автоматически'],
  ]) {
    await page.evaluate((value) => (window.testPhase = value), phase)
    await page.locator('.hero p').filter({ hasText: text }).waitFor()
  }
  const headerUpdate = page.locator('header [data-header-update]')
  await page.evaluate(() => window.simulateRelease({ Status: 'available', Version: '1.4.4' }))
  assert.equal(await headerUpdate.count(), 0)
  await page.goto(new URL('./ui/dist/index.html#portable', import.meta.url).href)
  await page.reload()
  await page.locator('.hero p').filter({ hasText: 'Служба не установлена' }).waitFor()
  await shot('idle-dark')
  assert.equal(await page.evaluate(() => window.forcedUpdateCheck), false)
  assert.equal(await headerUpdate.count(), 0)
  await page.evaluate(() => window.simulateRelease({ Status: 'available', Version: '1.4.4' }))
  await page.locator('header [data-header-update] + [aria-label="Reload"]').waitFor()
  await button('Обновить zakopW · v1.4.4').click()
  await page.locator('dialog').getByText('Обновить v1.4.4', { exact: true }).waitFor()
  assert.equal(await page.evaluate(() => window.requestedVersion), undefined)
  await page.evaluate(() => window.simulateRelease({ Status: 'available', Version: '1.4.3' }))
  await page.locator('dialog .primary').click()
  await page.locator('dialog [role=alert]').filter({ hasText: 'проверить пакет' }).waitFor()
  assert.equal(await page.evaluate(() => window.requestedVersion), '1.4.4')
  await page.keyboard.press('Escape')
  await page.evaluate(() => window.simulateRelease({ Status: 'failed', Version: '1.4.3' }))
  await button('Обновить zakopW · v1.4.3').waitFor()
  await page.evaluate(() => {
    delete window.requestedVersion
    window.simulateRelease({ Status: 'current', Version: '1.4.2' })
  })
  await headerUpdate.waitFor({ state: 'detached' })
  await click('Подключения')
  await page.locator('[data-entry="1"] .timing').click()
  await button('Открыть настройки').waitFor()
  await page.keyboard.press('Escape')
  await click('Подписки')
  await click('Обновить')
  await page.getByText('Подписка обновлена', { exact: true }).waitFor()
  assert.equal(await page.evaluate(() => window.refreshed.state), 'offline')
  await page.getByRole('status').click()
  await shot('subscriptions-dark')
  await page.locator('[data-schedule]').click()
  await page.locator('[data-follow]').check()
  await shot('edit-subscription')
  await page.keyboard.press('Escape')
  await click('Обзор')
  await click('Подключиться')
  await click('Открыть настройки')
  await page.locator('[data-setup]').waitFor()
  await page.locator('[data-app-update]').filter({ hasText: 'актуальная версия' }).waitFor()
  await page.evaluate(() => (window.mockRelease = { Status: 'available', Version: '1.4.4' }))
  await page.locator('[data-check-update]').click()
  await page.locator('[data-install-update]').click()
  assert.equal(await page.evaluate(() => window.forcedUpdateCheck), true)
  await page.locator('dialog .primary').click()
  await page.locator('dialog [role=alert]').filter({ hasText: 'проверить пакет' }).waitFor()
  assert.equal(await page.evaluate(() => window.requestedVersion), '1.4.4')
  await page.keyboard.press('Escape')
  await shot('portable')
  await page.locator('[data-setup]').click()
  await page.evaluate(() => (window.cancelSetup = true))
  await page.locator('dialog .primary').click()
  await page.locator('dialog').getByText('Запрос прав администратора отменён.').waitFor()
  await page.locator('[data-service]').filter({ hasText: 'Служба не установлена' }).waitFor()
  await page.locator('dialog .primary').click()
  await page.locator('[data-service]').filter({ hasText: 'Служба установлена' }).waitFor()
  await click('Обзор')
  await click('Подключиться')
  await click('Настройки')
  assert.ok(await page.locator('[data-setup]').isDisabled())
  await click('Подписки')
  await click('Обновить')
  await page.getByText('Подписка обновлена', { exact: true }).waitFor()
  assert.equal(await page.evaluate(() => window.refreshed.state), 'connected')
  await click('Обзор')
  await click('Отключиться')
  await click('Настройки')
  await page.locator('[data-setup]').click()
  await page.locator('dialog .primary').click()
  await page.locator('[data-service]').filter({ hasText: 'Служба не установлена' }).waitFor()
  await page.goto(new URL('./ui/dist/index.html#upgrade', import.meta.url).href)
  await page.reload()
  await click('Настройки')
  await page.locator('[data-service]').filter({ hasText: 'обновите службу' }).waitFor()
  await page.locator('[data-setup]').click()
  await page
    .locator('dialog')
    .getByText(/клиент восстановит его автоматически/)
    .waitFor()
  await page.locator('dialog .primary').click()
  await page.getByRole('status').filter({ hasText: 'Служба обновлена' }).waitFor()
  await click('Обзор')
  await page.locator('.hero.pending h2').filter({ hasText: 'Подключение…' }).waitFor()
  await page.evaluate(() => window.sessionConnected())
  await page.locator('.hero.active h2').filter({ hasText: 'Подключено' }).waitFor()
  await page.goto(new URL('./ui/dist/index.html#groups', import.meta.url).href)
  await page.reload()
  await click('Подключения')
  const badRow = page.locator('[data-entry="7"]')
  assert.ok(await badRow.locator('[data-select]').isDisabled())
  assert.equal(await badRow.locator('[data-address],.timing').count(), 0)
  await badRow.locator('[data-edit]').click()
  await page.locator('[data-reveal=Draft]').click()
  assert.equal(await page.locator('[data-replacement]').inputValue(), 'vmess://demo')
  await page.keyboard.press('Escape')
  assert.equal(((await badRow.innerText()).match(/Demo/g) || []).length, 1)
  assert.equal(await page.locator('.server').count(), 3)
  await page.locator('[data-entry="8"] .profile-issue').filter({ hasText: 'Без фрагментации' }).waitFor()
  assert.ok(await page.locator('[data-entry="8"] [data-select]').isEnabled())
  await shot('groups')
  await page.locator('[data-fold=g]').click()
  await page.reload()
  await click('Подключения')
  assert.equal(await page.locator('[data-fold=g]').getAttribute('aria-expanded'), 'false')
  await page.locator('.search input').fill('vmess')
  await badRow.waitFor()
  await page.locator('.search input').fill('')
  await page.locator('[data-fold=g]').click()
  await click('Проверить список')
  await page.waitForFunction(() => window.checked?.length === 2)
  assert.deepEqual(await page.evaluate(() => window.checked), ['1', '8'])
  await click('Подписки')
  await click('Добавить подписку')
  const choice = page.locator('dialog .group-choice .trigger')
  assert.ok(await choice.isEnabled())
  await page.locator('[data-group-auto]').check()
  assert.ok(await choice.isDisabled())
  await page.locator('[data-group-auto]').uncheck()
  await page.setViewportSize({ width: 1120, height: 940 })
  await page.waitForTimeout(300)
  await checkResize(page.locator('dialog[open]'), '.group-choice .trigger', true)
  await checkResize(page.locator('dialog[open]'), '[data-value=g]', false)
  await page.setViewportSize({ width: 940, height: 650 })
  await page.keyboard.press('Escape')
  await click('Подключения')
  await page.locator('[data-remove-group]').first().click()
  await page.locator('[data-purge]').check()
  await shot('purge')
  await page.locator('dialog .primary').click()
  await page.locator('[data-fold=g]').waitFor({ state: 'detached' })
  assert.equal(await page.evaluate(() => window.removedGroup), 'g')
  await click('Подписки')
  await page.getByText('EmptySource', { exact: true }).waitFor()
  await click('Тесты')
  const editor = page.locator('[data-site-editor]')
  await page.locator('[data-site=discord] [data-site-edit]').click()
  await editor.locator('[data-site-name]').fill('Мой тест')
  await editor.locator('[data-site-url]').fill('https://example.org/check')
  await editor.locator('[data-svg-file]').click()
  assert.equal(await editor.locator('[data-site-name]').inputValue(), 'Мой тест')
  const rawIcon =
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#35d4c3"/></svg>'
  await page.evaluate((raw) => (window.mockSVG = raw), rawIcon)
  await editor.locator('[data-svg-file]').click()
  await editor.locator('img').waitFor()
  await editor.locator('[data-svg-toggle]').click()
  const code = editor.locator('[data-svg-code]')
  assert.equal(await code.inputValue(), rawIcon)
  await code.fill(rawIcon.replace('</svg>', '<script>alert(1)</script></svg>'))
  await editor.locator('[role=alert]').waitFor()
  assert.ok(await editor.locator('.primary').isDisabled())
  await code.fill(rawIcon.replace('#35d4c3', '#90e0d9'))
  await editor.locator('[role=alert]').waitFor({ state: 'hidden' })
  await shot('site-editor')
  await editor.locator('.primary').click()
  await page.locator('[data-site=discord] [data-run]').click()
  await page.locator('[data-site=discord] [data-result=ok]').waitFor()
  assert.equal(await page.evaluate(() => window.customRequest), 'https://example.org/check')
  await page.locator('[data-site-add]').click()
  await editor.locator('[data-site-name]').fill('Пример')
  await editor.locator('[data-site-url]').fill('https://example.org/?token=fake')
  await editor.locator('.primary').click()
  await editor.locator('[role=alert]').waitFor()
  await editor.locator('[data-site-url]').fill('https://example.org/')
  await editor.locator('.primary').click()
  await page.getByText('Пример', { exact: true }).waitFor()
  await page.reload()
  await click('Тесты')
  assert.equal(await page.locator('[data-site]').count(), 10)
  await page.getByText('Мой тест', { exact: true }).waitFor()
  await page.waitForFunction(
    () => document.querySelector('[data-site=discord] .site-symbol img')?.naturalWidth > 0,
  )
  for (const key of ['discord', 'site-']) {
    await page.locator('[data-site^="' + key + '"] [data-site-edit]').click()
    await editor.locator('[data-delete-test]').click()
    await editor.locator('.primary').click()
    await editor.waitFor({ state: 'detached' })
  }
  await page.reload()
  await click('Тесты')
  assert.equal(await page.locator('[data-site]').count(), 8)
  assert.equal(await page.locator('[data-site=discord]').count(), 0)
  await page.goto(new URL('./ui/dist/index.html#balance', import.meta.url).href)
  await page.reload()
  await click('Подключения')
  const auto = page.locator('[data-entry="1"]')
  await auto.getByText(/Балансировщик.*leastLoad × 3/).waitFor()
  assert.equal(await auto.locator('.endpoint').count(), 0)
  await auto.locator('[data-address]').click()
  await auto.getByText(/first.example:443/).waitFor()
  assert.equal(await auto.locator('.endpoint').count(), 3)
  assert.ok((await auto.innerText()).includes('[2001:db8::1]:443'))
  await page.evaluate(() => (window.incomplete = true))
  await click('Проверить список')
  await auto.locator('.timing').filter({ hasText: 'Не завершено' }).waitFor()
  await page.evaluate(() => (window.incomplete = false))
  await click('Проверить список')
  await auto.locator('.timing').filter({ hasText: '42 мс' }).waitFor()
  assert.match(await auto.locator('.endpoint').first().innerText(), /Не проверен/)
  await auto.locator('.timing').click()
  await auto.locator('.timing').filter({ hasText: '2/3' }).waitFor()
  assert.match(await auto.locator('.endpoint').first().innerText(), /135 мс/)
  assert.match(await auto.locator('.endpoint').last().innerText(), /Нет ответа/)
  await shot('balancer')
  // A refresh while a test is in flight must not attach old times to new exits.
  await page.evaluate(() => {
    const app = window.go.main.App
    const measure = app.CheckConnection
    app.CheckConnection = async (...args) => {
      const results = await measure(...args)
      const next = await app.Load()
      next.Entries[0].Endpoints[0].Host = 'refreshed.example'
      next.Revision = (next.Revision ?? 0) + 1
      app.Load = async () => next
      app.Revision = async () => next.Revision
      await new Promise((resolve) => (window.finishRefresh = resolve))
      return results
    }
  })
  await auto.locator('.timing').click()
  await auto.getByText(/refreshed.example:443/).waitFor()
  await page.evaluate(() => window.finishRefresh())
  await auto.locator('.timing:not(:disabled)').waitFor()
  assert.equal(await auto.locator('.member-ms').count(), 0)
  await auto.locator('[data-edit]').click()
  await page.getByRole('button', { name: 'Выход балансировщика' }).click()
  await page.locator('dialog [data-value="1"]').click()
  await page.locator('[data-service-name]').waitFor()
  assert.equal(await page.locator('[data-host]').inputValue(), 'second.example')
  await page.keyboard.press('Escape')
  await page.goto(new URL('./ui/dist/index.html#editor', import.meta.url).href)
  await page.reload()
  await click('Подписки')
  await click('Обновить все')
  await page.getByText('Обновлено подписок 1 / 2', { exact: true }).waitFor()
  assert.deepEqual(await page.evaluate(() => window.batch), ['Demo', 'Empty'])
  await page.locator('.subscription-row .bad').filter({ hasText: 'не ответил' }).waitFor()
  await click('Подключения')
  await page.locator('[data-entry="2"] [data-edit]').click()
  assert.equal(await page.locator('[data-overwrite]').count(), 0)
  assert.equal(await page.locator('[data-user]').inputValue(), '')
  await page.locator('[data-reveal=User]').click()
  assert.equal(await page.locator('[data-user]').inputValue(), '11111111-2222-4333-8444-555555555555')
  await page.locator('[data-reveal=User]').click()
  assert.equal(await page.locator('[data-user]').inputValue(), '')
  const host = await page.locator('[data-host]').inputValue()
  await page.locator('[data-host]').fill('wrong')
  await page.locator('[data-edit-issue]').waitFor()
  await page.locator('[data-host]').fill(host)
  await page.locator('[data-sni]').fill('changed.example.org')
  await click('Транспорт')
  await page.locator('[data-value=grpc]').click()
  await page.locator('[data-service-name]').fill('demo')
  await shot('manual-key')
  await page.locator('dialog .primary').click()
  await page.locator('dialog').waitFor({ state: 'hidden' })
  const edited = await page.evaluate(() => window.edited)
  assert.equal(edited.ID, '2')
  assert.equal(edited.Fields.SNI, 'changed.example.org')
  assert.equal(edited.Fields.ServiceName, 'demo')
  assert.equal(edited.Fields.Transport, 'grpc')
  assert.equal(edited.Fields.User, '')
  await page.locator('[data-entry="2"] [data-edit]').click()
  await click('Протокол')
  await page.locator('[data-value=ss]').click()
  assert.equal(await page.locator('[data-password]').evaluate((el) => el.required), true)
  assert.equal(await page.locator('[data-sni]').count(), 0)
  await page.keyboard.press('Escape')
  for (const [locale, expected] of [
    ['en-GB', 'en'],
    ['de-DE', 'en'],
    ['ru-RU', 'ru'],
  ]) {
    const fresh = await browser.newPage({ locale })
    await fresh.goto(new URL('./ui/dist/index.html', import.meta.url).href)
    await fresh.locator('nav').waitFor()
    assert.equal(await fresh.locator('html').getAttribute('lang'), expected)
    await fresh.close()
  }
  assert.deepEqual(errors, [])
  console.log('Desktop interaction checks passed')
} finally {
  await browser.close()
}
