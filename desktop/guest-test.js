;(async () => {
  const guest = window.go.main.Guest,
    app = window.go.main.App
  const get = (selector) => document.querySelector(selector)
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
  async function wait(fn, duration = 50000) {
    const until = Date.now() + duration
    do {
      if (await fn()) return
      await sleep(120)
    } while (Date.now() < until)
    throw Error('timeout')
  }
  async function click(selector) {
    await wait(() => get(selector) && !get(selector).disabled)
    get(selector).click()
    await Promise.resolve()
  }
  function fill(selector, value) {
    const field = get(selector)
    field.value = value
    field.dispatchEvent(new Event('input', { bubbles: true }))
  }
  async function pause(stage) {
    await guest.Mark(stage)
    await wait(() => guest.Next(stage), 1200000)
  }
  const nav = (i) => click('nav button:nth-child(' + i + ')')
  const idle = () => wait(() => !get('dialog[open]') && !get('nav button').disabled)
  async function rule(action, field, value) {
    await click('.rules .toolbar .primary')
    await wait(() => get('#domains'))
    fill('dialog input', action)
    fill(field, value)
    if (action === 'proxy') {
      const domains = ['api4.ipif']
      if (await guest.Voice()) domains.push('discord', 'dis.gd')
      fill('#domains', domains.join('\n'))
    }
    if (action !== 'proxy') {
      await click('dialog .trigger')
      await click('dialog [role=option]:nth-child(' + (action === 'block' ? 3 : 2) + ')')
    }
    await click('dialog .primary')
    await idle()
    for (let i = document.querySelectorAll('.rule').length; i > 1; i--) {
      await click('.rule:nth-child(' + i + ') .tools button:first-child')
      await idle()
    }
  }
  try {
    const service = await guest.Service()
    if (await guest.XrayDesktop()) {
      if (!service || !(await guest.Tray())) throw Error()
      await guest.Mark('tray')
      await guest.Mark('boot')
      await wait(async () => get('.hero') && (await app.Status()) === 'disconnected')
      const peers = await guest.ProtocolTrial()
      if (peers || (await guest.ProfileTrial())) {
        const stages = peers ? ['hy2', 'trojan', 'ss', 'socks', 'salamander'] : ['xhttp', 'grpc', 'mask']
        if (peers) {
          for (const stage of stages) {
            const link = await guest.PeerLink(stage)
            if (link) await app.ImportInto(stage, link, '')
          }
          await guest.Mark('manual')
        } else try {
          await app.Subscription('Trial', await guest.Source(false), '', false, 0, '')
        } catch (error) {
          const text = String(error)
          const category = text.includes('429') ? 'rate' : text.includes('сертификат') ? 'certificate'
            : text.includes('вовремя') ? 'timeout' : text.includes('формат') ? 'format' : 'other'
          await guest.Mark('failure-' + category)
          throw Error()
        }
        if (!peers) await guest.Mark('subscription')
        await app.Save([
          { name: 'Proxy', action: 'proxy', processes: ['C:\\Lab\\selected.exe'], domains: ['equal:api4.ipify.org'], prefixes: [] },
        ])
        const entries = (await app.Load()).Entries.filter((e) => !e.Unsupported)
        const used = new Set()
        async function changeMode(mode) {
          const before = (await app.Traffic()).Generation
          if (!(await guest.TrayCommand(mode))) throw Error()
          await wait(async () => (await app.Traffic()).Generation > before && (await app.Status()) === 'connected')
          if ((await app.Load()).Mode !== mode) throw Error()
        }
        let last
        for (const stage of stages) {
          let connected = false
          const candidates = entries.filter((e) => peers ? e.Source === stage : stage === 'mask' ? e.FinalMask : e.Transport === stage)
          if (candidates.length) await guest.Mark(stage + 'Found')
          const fresh = candidates.filter((e) => !used.has(e.ID))
          for (const entry of (fresh.length ? fresh : candidates).slice(0, 3)) {
            const [check] = await app.CheckConnections([entry.ID], 'https')
            if (check.ID !== entry.ID || check.Millis < 0) continue
            await guest.Mark(stage + 'HTTPS')
            await app.Catalog('select', entry.ID, '')
            if ((await app.Status()) === 'disconnected') await app.Control('connect')
            if ((await app.Status()) !== 'connected') throw Error()
            used.add(entry.ID)
            last = entry
            connected = true
            break
          }
          await pause(stage)
          if (connected) {
            await changeMode('global')
            await pause(stage + 'Global')
            await changeMode('selective')
          }
        }
        if (last && !peers) {
          const generation = (await app.Traffic()).Generation
          await app.EditConnection({ ID: last.ID, Label: 'LabEdit', Host: last.Host, Port: last.Port, Replacement: '' })
          if (!(await app.Load()).Entries.some((e) => e.ID === last.ID && e.Label === 'LabEdit')) throw Error()
          await guest.Mark('edited')
          await app.Catalog('refresh', 'Trial', '')
          const restored = (await app.Load()).Entries.find((e) => e.Selected)
          if (restored?.ID !== last.ID || restored.Label === 'LabEdit' || restored.Transport !== last.Transport ||
              restored.FinalMask !== last.FinalMask || (await app.Traffic()).Generation !== generation) throw Error()
          await guest.Mark('refreshed')
        }
        if (last) await app.Control('disconnect')
        await guest.Mark('finished')
        window.runtime.EventsEmit('guest-done')
        return
      }
      let denied = false
      try {
        await app.Catalog('import', 'Unsupported', 'unknown://203.0.113.1:1080')
      } catch {
        denied = true
      }
      if (!denied || (await app.Load()).Entries.length) throw Error()
      await nav(2)
      await click('.toolbar .primary')
      await wait(() => get('dialog textarea'))
      fill('dialog input', 'XrayLab')
      fill('dialog textarea', await guest.Source(true))
      await click('dialog .primary')
      await idle()
      await guest.Mark('manual')
      const entries = (await app.Load()).Entries
      if (entries.length !== 1 || entries[0].Scheme !== 'vless') throw Error()
      if (!entries[0].Selected) await app.Catalog('select', entries[0].ID, '')
      if (!(await guest.Matches())) throw Error()
      await guest.Mark('selected')
      await nav(4)
      await rule('proxy', '#processes', 'C:\\Lab\\selected.exe')
      await guest.Mark('saved')
      await nav(1)
      await click('.power')
      await wait(() => get('.power.online'))
      const generation = async () => (await app.Traffic()).Generation
      let before = await generation()
      const sample = setInterval(() => {
        if (/[1-9]/.test(get('.rates')?.textContent || '')) {
          clearInterval(sample)
          guest.Mark('graph')
        }
      }, 250)
      await pause('connected')
      await nav(2)
      const timing = '[data-entry="' + entries[0].ID + '"] .timing'
      await click(timing)
      await wait(() => /\d+\s*(ms|мс)/i.test(get(timing)?.textContent || ''), 18000)
      if ((await generation()) !== before || !(await guest.Matches())) throw Error()
      await guest.Mark('httpsVL')
      await nav(1)
      const original = (await app.Load()).Rules
      const blocked = { name: 'Test', action: 'block', processes: [], domains: ['equal:api4.ipify.org'], prefixes: [] }
      for (const [stage, change] of [
        ['applied', () => app.Save([blocked, ...original])],
        ['restored', () => app.Save(original)],
        ['reload', () => app.Control('reload')],
        ['googleDNS', () => app.SetDNS({ protocol: 'https', provider: 'google', route: 'proxy' })],
        ['global', () => guest.TrayCommand('global')],
        ['cloudDNS', () => app.SetDNS({ protocol: 'tls', provider: 'cloudflare', route: 'proxy' })],
        ['selectiveBack', () => guest.TrayCommand('selective')],
      ]) {
        await change()
        await wait(async () => (await generation()) > before && (await app.Status()) === 'connected')
        before = await generation()
        const state = await app.Load()
        if (state.Mode !== (stage === 'global' || stage === 'cloudDNS' ? 'global' : 'selective')) throw Error()
        if (stage === 'selectiveBack' && state.DNS.protocol !== 'tls') throw Error()
        await pause(stage)
      }
      if (!(await guest.TrayCommand('disconnect'))) throw Error()
      await wait(async () => (await app.Status()) === 'disconnected' && !get('.power.online'))
      await pause('offline')
      await app.SetDNS({ protocol: '', provider: '', route: '' })
      await app.SetPreference('CloseToTray', false)
      await app.Control('connect')
      await wait(() => get('.power.online'))
      await guest.Mark('finished')
      window.runtime.EventsEmit('guest-done')
      return
    }
    if (service) {
      if (!(await guest.Tray())) throw Error()
      await guest.Mark('tray')
    }
    if (await guest.Restarted()) {
      const pref = await app.Preferences()
      if (!pref.AutoStart || !pref.CloseToTray || !(await guest.Matches())) throw Error()
      await guest.Mark('login')
      await app.SetPreference('AutoStart', false)
      if ((await app.Preferences()).AutoStart) throw Error()
      if (await guest.Icon()) window.runtime.Quit()
    } else {
      await guest.Mark('boot')
      await wait(async () => get('.hero') && (await app.Status()) === 'disconnected')
      await guest.Mark(document.documentElement.lang)
      await nav(7)
      await click('button[lang=ru]')
      await wait(() => get('header h1').textContent === 'Настройки')
      await click('button[lang=en]')
      await wait(() => get('header h1').textContent === 'Settings')
      if (service) {
        await nav(2)
        await click('[data-group-create]')
        await wait(() => get('dialog input'))
        fill('dialog input', 'Европа')
        await click('dialog .primary')
        await idle()
      }
      for (const manual of [false, false, true]) {
        await nav(manual ? 2 : 3)
        await click('.toolbar .primary')
        await wait(() => get('dialog textarea'))
        fill('dialog input', manual ? 'Manual' : 'Guest')
        fill('dialog textarea', await guest.Source(manual))
        if (!manual) fill('dialog input[type=number]', '1')
        if (service) {
          await click('dialog .group-choice .trigger')
          await click('dialog [role=option]:nth-child(2)')
        }
        await click('dialog .primary')
        await wait(() => !get('dialog[open]') || get('dialog [role=alert]'))
        if (get('dialog[open]')) {
          if (manual) throw Error()
          const text = get('dialog [role=alert]').textContent
          await guest.Mark(
            text.includes('certificate')
              ? 'certificate'
              : text.includes('timed out')
                ? 'timeout'
                : text.includes('unsupported')
                  ? 'format'
                  : 'other',
          )
          await sleep(1000)
          await click('dialog .secondary')
          continue
        }
        await guest.Mark(manual ? 'manual' : 'subscription')
        if (!(await guest.Matches())) {
          await nav(2)
          const rows = (await app.Load()).Entries
          for (let i = 0; i < rows.length; i++) {
            if (rows[i].Scheme !== 'vless' || rows[i].Selected || rows[i].Unsupported) continue
            await click('[data-entry="' + rows[i].ID + '"] [data-select]')
            await idle()
            if (await guest.Matches()) break
          }
        }
        if (await guest.Matches()) break
      }
      if (!(await guest.Matches())) throw Error()
      await guest.Mark('selected')
      if (service) {
        const original = (await app.Load()).Entries.find((e) => e.Selected)
        if (original.Subscription) {
          await nav(3)
          const u = original.Schedule.Usage
          if (u.HasTotal || u.HasUsed || u.HasExpiry) await wait(() => get('.usage small'))
          if (u.HasTotal || u.HasUsed) await guest.Mark('usage')
          if (u.HasExpiry) await guest.Mark('expiry')
          await nav(2)
          await click('[data-entry="' + original.ID + '"] [data-edit]')
          await wait(() => get('[data-overwrite]'))
          const port = original.Port === 444 ? 445 : 444
          fill('[data-port]', String(port))
          await click('dialog .primary')
          await idle()
          const changed = (await app.Load()).Entries.find((e) => e.ID === original.ID)
          if (
            !changed ||
            changed.Port !== port ||
            !changed.Subscription ||
            changed.Group !== original.Group ||
            changed.Source !== original.Source
          )
            throw Error()
          await app.EditConnection({
            ID: original.ID,
            Label: original.Label,
            Host: original.Host,
            Port: original.Port,
            Replacement: '',
          })
          if (!(await guest.Matches())) throw Error()
          await guest.Mark('subscriptionEdit')
        }
        await nav(2)
        if (!(await guest.DemoClipboard(false))) throw Error()
        await click('[data-paste]')
        await wait(() => get('dialog textarea')?.value.includes('203.0.113.1'))
        await guest.DemoClipboard(true)
        fill('dialog input', 'PasteDemo')
        await click('dialog .primary')
        await idle()
        const pasted = (await app.Load()).Entries.filter((e) => e.Source === 'PasteDemo')
        if (pasted.length !== 2) throw Error()
        await guest.Mark('pasted')
        await click('[data-entry="' + pasted[0].ID + '"] [data-edit]')
        await wait(() => get('[data-host]'))
        fill('[data-host]', 'demo.example.org')
        fill('[data-port]', '1081')
        await click('dialog .primary')
        await idle()
        const after = (await app.Load()).Entries.filter((e) => e.Source === 'PasteDemo')
        if (
          after.length !== 2 ||
          after[0].ID !== pasted[0].ID ||
          after[0].Host !== 'demo.example.org' ||
          after[0].Port !== 1081 ||
          after[1].Port !== 1080 ||
          !(await guest.Matches())
        )
          throw Error()
        await app.Catalog('remove', 'PasteDemo', '')
        await guest.Mark('edited')
      }
      await nav(4)
      await rule('proxy', '#processes', 'selected.exe\nDiscord.exe')
      await guest.Mark('saved')
      if (service) {
        const file = await guest.SettingsFixture()
        if (file.mode !== 'selective' || file.rules.length !== 1 || !file.preferences.CloseToTray)
          throw Error()
        await app.Save([])
        await app.ApplySettings(file, false)
        const imported = await app.Load()
        if (JSON.stringify(imported.Rules) !== JSON.stringify(file.rules) || !(await guest.Matches()))
          throw Error()
        await guest.Mark('settingsFile')
      }
      if (service) {
        await nav(7)
        for (const key of ['AutoStart']) {
          await click('[data-setting="' + key + '"]')
          await wait(async () => (await app.Preferences())[key], 5000)
        }
        await app.Control('connect')
        await guest.Mark('staged')
        window.runtime.EventsEmit('guest-done')
        return
      }
      await nav(1)
      await click('.power')
      await idle()
    }
    await wait(() => get('.power.online'))
    if (service) {
      const selected = (await app.Load()).Entries.find((e) => e.Selected)
      const group = (await app.Load()).Groups[0]
      if (
        !group ||
        selected.Group !== group.ID ||
        selected.SourceGroup !== group.ID ||
        group.Last !== selected.ID
      )
        throw Error()
      await guest.Mark('grouped')
      if (selected.Subscription) {
        if (selected.Schedule.Hours !== 1 || !(await app.Revision())) throw Error()
        await guest.Mark(selected.Schedule.RetryAfter ? 'deferred' : 'scheduled')
        if (selected.Schedule.Failure) await guest.Mark('failure-' + selected.Schedule.Failure)
        if (selected.Schedule.ServerHours > 0) await guest.Mark('interval')
        const before = (await app.Traffic()).Generation
        await nav(3)
        await click('[data-schedule]')
        await click('[data-follow]')
        await click('dialog .primary')
        await idle()
        if (
          get('[data-refresh]').disabled ||
          !(await app.Load()).Entries.find((e) => e.Selected).Schedule.Follow
        )
          throw Error()
        await click('[data-refresh]')
        await idle()
        if (
          !get('[data-updated]') ||
          !(await guest.Matches()) ||
          (await app.Traffic()).Generation !== before ||
          (await app.Status()) !== 'connected'
        )
          throw Error()
        await guest.Mark('scheduleEdited')
        await nav(1)
      }
    }
    let seen = false
    const sample = setInterval(() => {
      if (!seen && /[1-9]/.test(get('.rates')?.textContent || '')) {
        seen = true
        guest.Mark('graph')
      }
    }, 300)
    await pause('connected')
    if (service) {
      const current = await app.Load()
      const first = current.Entries.find((e) => e.Selected)
      const second = await guest.SecondID()
      const other =
        current.Entries.find((e) => e.ID === second) ?? current.Entries.find((e) => e.Scheme === 'hysteria2')
      const row = (entry) => '[data-entry="' + entry.ID + '"] '
      await nav(2)
      if (!other) throw Error('missing second profile')
      const generation = async () => (await app.Traffic()).Generation
      const gen = await generation()
      for (const entry of [first, other]) {
        await click(row(entry) + '.timing')
        await wait(() => get(row(entry) + '.timing').textContent.trim().length > 0, 18000)
        if (!/\d+ ms/.test(get(row(entry) + '.timing').textContent) || !get(row(entry) + ' [data-country]')) {
          await guest.Mark('probeFailed')
          throw Error('check')
        }
        await guest.Mark(entry === first ? 'httpsVL' : 'httpsHY')
      }
      if ((await generation()) !== gen || !(await guest.Matches())) throw Error('check changed session')
      await guest.Mark('latency')
      await click(row(other) + '[data-move]')
      await click('dialog .group-choice .trigger')
      await click('dialog [data-value=""]')
      await click('dialog .primary')
      await idle()
      if ((await generation()) !== gen) throw Error()
      await click(row(other) + '[data-select]')
      await idle()
      const alt = await app.Load()
      if (
        alt.State !== 'connected' ||
        !((await generation()) > gen) ||
        !alt.Entries.some((e) => e.Selected && e.ID === other.ID && e.Group === '')
      )
        throw Error()
      await pause('alternate')
      const prev = await generation()
      await click('.group-tools .trigger')
      await click('.group-tools [data-value="' + first.Group + '"]')
      await click('[data-last]')
      await idle()
      if (!(await guest.Matches()) || (await generation()) <= prev || (await app.Status()) !== 'connected')
        throw Error()
      await nav(1)
      await pause('restored')
      if (!(await guest.Wake())) throw Error()
      await pause('wake')
      await pause('network')
      await wait(() => get('.power.online'))
      const rules = JSON.stringify((await app.Load()).Rules)
      async function changeDNS(protocol, provider, stage) {
        await nav(7)
        await click('[data-dns]')
        await click('[data-protocol="' + protocol + '"]')
        await click('[data-dns-add]')
        await wait(() => get('[data-dns-name]'))
        fill('[data-dns-name]', provider)
        if (protocol === 'https') {
          fill('[data-dns-address]', 'https://dns.google/dns-query')
        } else {
          fill('[data-dns-address]', 'one.one.one.one:853')
          fill('[data-dns-ip]', '1.1.1.1')
        }
        await click('dialog .primary')
        await wait(() => get('[data-dns-edit]'))
        await wait(() => !get('dialog .primary').disabled)
        await click('dialog .primary')
        await idle()
        const snapshot = await app.Load()
        if (
          snapshot.DNS.protocol !== protocol ||
          snapshot.DNS.provider !== 'custom:' + provider ||
          snapshot.DNS.route !== 'proxy' ||
          snapshot.DNS.fallback ||
          snapshot.State !== 'connected'
        )
          throw Error('dns')
        await nav(1)
        await pause(stage)
      }
      await changeDNS('https', 'Lab Google', 'googleDNS')
      for (const mode of ['global', 'selective']) {
        if (!(await guest.TrayCommand(mode))) throw Error()
        await wait(() => get('[data-routing] b')?.textContent.toLowerCase() === mode)
        await guest.Mark(mode === 'global' ? 'trayGlobal' : 'traySelective')
        const snapshot = await app.Load()
        if (
          snapshot.Mode !== mode ||
          snapshot.State !== 'connected' ||
          JSON.stringify(snapshot.Rules) !== rules
        )
          throw Error('mode')
        if (snapshot.DNS.provider !== (mode === 'global' ? 'custom:Lab Google' : 'custom:Lab Cloudflare'))
          throw Error('DNS reset')
        await pause(mode === 'global' ? 'global' : 'selectiveBack')
        if (mode === 'global') await changeDNS('tls', 'Lab Cloudflare', 'cloudDNS')
      }
    }
    await nav(4)
    await rule('block', '#prefixes', '1.1.1.1/32')
    await pause('applied')
    await rule('direct', '#prefixes', '1.1.1.1/32')
    await pause('direct')
    await nav(1)
    await click('[aria-label=Reload]')
    await click('dialog .primary')
    await idle()
    await pause('reload')
    await pause('crash')
    await wait(
      () =>
        !get('.power.online') &&
        (service
          ? get('.hero h2').textContent.includes('Waiting')
          : get('.hero p').textContent.includes('unreachable')),
    )
    clearInterval(sample)
    await pause('offline')
    if (!service) {
      await wait(async () => (await app.Status()) === 'disconnected')
      await wait(() => get('.hero p').textContent.includes('directly'))
      await click('.power')
    }
    await wait(() => get('.power.online'))
    if (await guest.Service()) {
      await pause('reconnected')
      await wait(
        () =>
          !get('.power.online') &&
          (service
            ? get('.hero h2').textContent.includes('Waiting')
            : get('.hero p').textContent.includes('unreachable')),
      )
      await pause('stopped')
      await wait(async () => (await app.Status()) === 'connected')
      await wait(() => get('.power.online'))
    }
    if (service) {
      if (!(await guest.TrayCommand('disconnect'))) throw Error()
      await wait(() => !get('.power.online'))
      await guest.Mark('trayOff')
    } else {
      await click('.power')
      await idle()
    }
    if (service) {
      if (!(await guest.Wake())) throw Error()
      await sleep(5500)
    }
    if ((await app.Status()) !== 'disconnected' || !seen) throw Error()
    if (service) {
      // The installed EXE probe expects the initial proxy configuration.
      // Remove the higher priority direct/block fixtures for 1.1.1.1.
      const saved = (await app.Load()).Rules
      const proxy = saved.filter((r) => r.action === 'proxy')
      if (proxy.length !== 1 || saved[0].action !== 'direct') throw Error()
      await app.Save(proxy)
      await app.SetPreference('CloseToTray', false)
    }
    await guest.Mark('finished')
  } catch {
    await guest.Mark('failure')
  }
  window.runtime.EventsEmit('guest-done')
})()
