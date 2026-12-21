<script setup lang="ts">
import { computed, ref } from 'vue'
import { Plus, Trash2 } from 'lucide-vue-next'
import type { ConnectionFields, Entry } from './api'
import { t } from './i18n'
import SecretInput from './SecretInput.vue'
import Choice from './Choice.vue'

const props = defineProps<{
  entry: Entry
  member: number
  issue: string
  fields: ConnectionFields
  disabled: boolean
}>()
const f = props.fields
const saved = { scheme: f.Scheme, auth: f.Auth, obfs: f.Obfs }
const same = computed(() => saved.scheme === f.Scheme)
const vless = computed(() => f.Scheme === 'vless')
const trojan = computed(() => f.Scheme === 'trojan')
const hy2 = computed(() => f.Scheme === 'hysteria2')
const reality = ref(!!f.PublicKey)
const protocols = [
  { value: 'vless', label: 'VLESS' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'hysteria2', label: 'Hysteria2' },
  { value: 'ss', label: 'Shadowsocks' },
  { value: 'socks5', label: 'SOCKS5' },
]
const transports = [
  { value: 'tcp', label: 'TCP' },
  { value: 'ws', label: 'WebSocket' },
  { value: 'xhttp', label: 'XHTTP' },
  { value: 'grpc', label: 'gRPC' },
]
const options = (values: string[], empty = t.value.editDefault) =>
  values.map((value) => ({ value, label: value || empty }))
function protocol(value: string) {
  if (f.Scheme === value) return
  f.Scheme = value
  reality.value = false
  f.User = f.Password = f.Obfs = f.ObfsPassword = ''
  f.Auth = same.value && saved.auth
  f.Method = value === 'ss' ? 'aes-256-gcm' : ''
  f.SNI = f.ALPN = f.Fingerprint = f.Flow = ''
  f.PublicKey = f.ShortID = f.SpiderX = f.SupportsX25519MLKEM768 = ''
  f.Extra = f.QUIC = ''
  f.Fragments = []
  f.Transport = vless.value || trojan.value ? 'tcp' : ''
  f.Path = f.WSHost = f.Mode = f.ServiceName = f.Authority = ''
}
function transport(value: string) {
  if (f.Transport === value) return
  f.Transport = value
  f.Extra = ''
  f.Path = f.WSHost = f.Mode = f.ServiceName = f.Authority = f.Flow = ''
}
function security(value: string) {
  reality.value = value === 'Reality'
  if (!reality.value) f.PublicKey = f.ShortID = f.SpiderX = f.SupportsX25519MLKEM768 = ''
}
function obfuscation(value: string) {
  if (f.Obfs === value) return
  f.Obfs = value
  f.ObfsPassword = ''
}
</script>

<template>
  <fieldset class="connection-fields" :disabled="disabled" spellcheck="false">
    <label class="wide"
      >{{ t.editName }}<input v-model="entry.Label" required maxlength="512" autocomplete="off"
    /></label>
    <div>
      {{ t.editProtocol
      }}<Choice
        :label="t.editProtocol"
        :options="protocols"
        :model-value="f.Scheme"
        @update:model-value="protocol(String($event))"
      />
    </div>
    <label class="wide"
      >{{ t.editHost
      }}<input
        :aria-invalid="issue === 'host'"
        data-host
        v-model.trim="entry.Host"
        required
        maxlength="253"
        autocomplete="off"
    /></label>
    <label
      >{{ t.editPort
      }}<input
        :aria-invalid="issue === 'port'"
        data-port
        type="number"
        v-model="entry.Port"
        min="1"
        max="65535"
        required
    /></label>

    <label v-if="f.Scheme === 'socks5'" class="row follow full">
      <input type="checkbox" v-model="f.Auth" @change="f.User = f.Password = ''" />{{ t.editAuth }}
    </label>
    <label v-if="vless || f.Auth" :class="{ full: f.Auth }"
      >{{ vless ? 'UUID' : t.editUser }}
      <SecretInput
        :id="entry.ID"
        :member="member"
        field="User"
        :aria-invalid="issue === 'uuid'"
        data-user
        v-model="f.User"
        :maxlength="vless ? 36 : 255"
        :pattern="vless ? '[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}' : undefined"
        :required="!same || (!vless && !saved.auth)"
        :saved="!!(same && (vless || saved.auth))"
      />
    </label>
    <label
      v-if="trojan || hy2 || f.Scheme === 'ss' || f.Auth"
      :class="{ wide: hy2, full: f.Auth || f.Scheme === 'ss' }"
      >{{ t.editPassword }}
      <SecretInput
        :id="entry.ID"
        :member="member"
        field="Password"
        data-password
        v-model="f.Password"
        :required="!same || (f.Auth && !saved.auth)"
        :saved="!!(same && (!f.Auth || saved.auth))"
      />
    </label>
    <div v-if="f.Scheme === 'ss'" class="wide">
      {{ t.editMethod }}
      <Choice
        :label="t.editMethod"
        :options="options(['aes-128-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305'])"
        :model-value="f.Method"
        @update:model-value="f.Method = String($event)"
      />
    </div>
    <template v-if="vless || trojan">
      <div :class="{ wide: trojan }">
        {{ t.editTransport }}
        <Choice
          :label="t.editTransport"
          :options="
            (trojan ? transports.slice(0, 2) : transports).filter((o) => !reality || o.value !== 'ws')
          "
          :model-value="f.Transport"
          @update:model-value="transport(String($event))"
        />
      </div>
      <div v-if="vless">
        {{ t.editSecurity }}
        <Choice
          :label="t.editSecurity"
          :disabled="f.Transport === 'ws'"
          :options="options(['TLS', 'Reality'])"
          :model-value="reality ? 'Reality' : 'TLS'"
          @update:model-value="security(String($event))"
        />
      </div>
    </template>
    <div v-if="hy2">
      Obfs
      <Choice
        label="Obfs"
        :options="options(['', 'salamander'], t.editNone)"
        :model-value="f.Obfs"
        @update:model-value="obfuscation(String($event))"
      />
    </div>
    <label class="full" v-if="f.Obfs"
      >{{ t.editObfsPassword }}
      <SecretInput
        :id="entry.ID"
        :member="member"
        field="ObfsPassword"
        v-model="f.ObfsPassword"
        :saved="!!(same && saved.obfs)"
        :required="!same || !saved.obfs"
      />
    </label>
    <template v-if="vless || trojan || hy2">
      <label
        >SNI<input
          :aria-invalid="issue === 'sni'"
          data-sni
          v-model.trim="f.SNI"
          :placeholder="entry.Host"
          maxlength="253"
          autocomplete="off"
      /></label>
      <div :data-tip="hy2 ? t.editMetadata : undefined">
        Fingerprint
        <Choice
          label="Fingerprint"
          :options="
            options([
              '',
              'chrome',
              'firefox',
              'safari',
              'edge',
              'ios',
              'android',
              'random',
              'randomized',
              'qq',
              '360',
              'randomizednoalpn',
              'hellogolang',
            ])
          "
          :model-value="f.Fingerprint"
          @update:model-value="f.Fingerprint = String($event)"
        />
      </div>
      <label :data-tip="reality ? t.editMetadata : undefined"
        >ALPN<input
          v-model.trim="f.ALPN"
          :placeholder="hy2 ? 'h3' : t.editDefault"
          :pattern="hy2 ? 'h3' : undefined"
      /></label>
    </template>
    <template v-if="reality">
      <label class="wide"
        >Public key<input
          data-public-key
          v-model.trim="f.PublicKey"
          required
          pattern="[A-Za-z0-9_\-]{43}"
          autocomplete="off"
      /></label>
      <label
        >Short ID<input
          v-model.trim="f.ShortID"
          pattern="([a-fA-F0-9]{2}){0,8}"
          maxlength="16"
          autocomplete="off"
      /></label>
      <label>SpiderX<input v-model="f.SpiderX" autocomplete="off" /></label>
      <div :data-tip="t.editMetadata">
        X25519MLKEM768
        <Choice
          label="X25519MLKEM768"
          :options="options(['', 'true', 'false'])"
          :model-value="f.SupportsX25519MLKEM768"
          @update:model-value="f.SupportsX25519MLKEM768 = String($event)"
        />
      </div>
    </template>
    <div v-if="vless && f.Transport === 'tcp'">
      Flow
      <Choice
        label="Flow"
        :options="options(['', 'xtls-rprx-vision'], t.editNone)"
        :model-value="f.Flow"
        @update:model-value="f.Flow = String($event)"
      />
    </div>
    <template v-if="f.Transport === 'ws' || f.Transport === 'xhttp'">
      <label>Host<input v-model.trim="f.WSHost" maxlength="512" autocomplete="off" /></label>
      <label :class="{ wide: f.Transport === 'ws' }"
        >Path<input
          :aria-invalid="issue === 'path'"
          data-path
          v-model="f.Path"
          pattern="/.*"
          maxlength="4096"
          autocomplete="off"
      /></label>
    </template>
    <template v-if="f.Transport === 'grpc'">
      <label
        >Service name<input data-service-name v-model="f.ServiceName" maxlength="1024" autocomplete="off"
      /></label>
      <label>Authority<input v-model.trim="f.Authority" maxlength="512" autocomplete="off" /></label>
    </template>
    <div v-if="f.Transport === 'grpc' || f.Transport === 'xhttp'">
      {{ t.editMode }}
      <Choice
        :label="t.editMode"
        :options="
          f.Transport === 'grpc'
            ? options(['', 'multi'], 'gun')
            : options(['', 'auto', 'packet-up', 'stream-up', 'stream-one'])
        "
        :model-value="f.Mode"
        @update:model-value="f.Mode = String($event)"
      />
    </div>
    <label class="full" v-if="f.Transport === 'xhttp'"
      >XHTTP · extra / downloadSettings (JSON)
      <textarea rows="3" maxlength="8192" v-model.trim="f.Extra" :aria-invalid="issue === 'extra'" />
    </label>
    <label class="full" v-if="hy2"
      >FinalMask · quicParams (JSON)
      <textarea rows="3" maxlength="8192" v-model.trim="f.QUIC" :aria-invalid="issue === 'mask'" />
    </label>
    <template v-if="vless">
      <div v-for="(layer, i) in f.Fragments" :key="i" class="full layer">
        <div class="row full">
          <b>TCP fragment · {{ i + 1 }}</b>
          <button type="button" class="icon push" :aria-label="t.remove" @click="f.Fragments.splice(i, 1)">
            <Trash2 :size="16" />
          </button>
        </div>
        <label>{{ t.editPackets }}<input v-model.trim="layer.Packets" placeholder="tlshello" /></label>
        <label>{{ t.editLengths }}<input v-model.trim="layer.Lengths" required placeholder="10-20" /></label>
        <label>{{ t.editDelays }}<input v-model.trim="layer.Delays" placeholder="0-5" /></label>
        <label>{{ t.editMaxSplit }}<input v-model.trim="layer.MaxSplit" /></label>
        <small class="full">{{ t.editRanges }}</small>
      </div>
      <button
        v-if="f.Fragments.length < 4"
        type="button"
        class="link full"
        @click="
          f.Fragments.push({
            Packets: '',
            Lengths: '',
            Delays: '',
            MaxSplit: '',
          })
        "
      >
        <Plus :size="16" />{{ t.editFragment }}
      </button>
    </template>
  </fieldset>
</template>

<style scoped>
.connection-fields,
.layer {
  display: grid;
  min-width: 0;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
  padding: 0;
  border: 0;
  margin: 0;
}
.wide {
  grid-column: span 2;
}
.full {
  grid-column: 1/-1;
}
.connection-fields > div {
  font-size: 13px;
  font-weight: 650;
}
.choice {
  margin-top: 7px;
}
.connection-fields :deep(.trigger),
.connection-fields input:not([type='checkbox']) {
  height: 40px;
  font-size: 13px;
}
.connection-fields :deep([role='listbox']) {
  max-height: 180px;
  overflow: auto;
  scrollbar-width: thin;
}
.connection-fields input::placeholder {
  font-size: 11px;
  color: var(--sub);
}
.layer {
  grid-template-columns: repeat(4, minmax(0, 1fr));
  border-top: 1px solid var(--line);
  padding-top: 10px;
}
.connection-fields :deep([aria-invalid='true']),
.connection-fields :deep(input:invalid) {
  border-color: var(--red, #dc5757);
}
.connection-fields textarea {
  height: 76px;
  font-family: monospace;
  font-size: 12px;
}
.layer small {
  margin-top: 0;
}
.link {
  justify-self: start;
}
</style>
