<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { api, getToken } from '../api/client'

const props = defineProps<{
  jobId: string
  active: boolean
}>()

const imgRef = ref<HTMLImageElement | null>(null)
const frameUrl = ref('')
const vpWidth = ref(1280)
const vpHeight = ref(900)
const loadingFrame = ref(false)
const screenError = ref('')
const sending = ref(false)
const textInput = ref('')
const clickDot = ref<{ xPct: number; yPct: number; key: number } | null>(null)

let unmounted = false
let fetching = false
let pollTimer: ReturnType<typeof setTimeout> | null = null
let clickSeq = 0

function revokeFrame() {
  if (frameUrl.value) {
    URL.revokeObjectURL(frameUrl.value)
    frameUrl.value = ''
  }
}

function stopLoop() {
  if (pollTimer !== null) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
}

async function fetchFrame(manual = false) {
  if (unmounted || !props.active || !props.jobId || fetching) return
  fetching = true
  if (manual) loadingFrame.value = true
  try {
    const token = getToken()
    const headers: Record<string, string> = {}
    if (token) headers.Authorization = `Bearer ${token}`
    const res = await fetch(`/admin/api/v1/codex-tools/jobs/${encodeURIComponent(props.jobId)}/screen?t=${Date.now()}`, {
      method: 'GET',
      headers,
      cache: 'no-store'
    })
    if (unmounted || !props.active) return
    if (!res.ok) {
      if (res.status === 409 || res.status === 404) {
        screenError.value = ''
        return
      }
      screenError.value = `无法加载远程画面（HTTP ${res.status}）`
      return
    }
    const w = Number(res.headers.get('X-Viewport-Width'))
    const h = Number(res.headers.get('X-Viewport-Height'))
    if (w > 0 && h > 0) {
      vpWidth.value = w
      vpHeight.value = h
    }
    const blob = await res.blob()
    if (unmounted || !props.active) return
    const nextUrl = URL.createObjectURL(blob)
    revokeFrame()
    frameUrl.value = nextUrl
    screenError.value = ''
  } catch (e) {
    if (!unmounted && props.active) {
      screenError.value = `远程画面连接波动：${(e as Error).message}`
    }
  } finally {
    fetching = false
    loadingFrame.value = false
  }
}

function scheduleNext(delay = 750) {
  stopLoop()
  if (unmounted || !props.active) return
  pollTimer = setTimeout(async () => {
    await fetchFrame(false)
    scheduleNext(750)
  }, delay)
}

async function onScreenClick(event: MouseEvent) {
  const img = imgRef.value
  if (!img || !props.active || sending.value) return
  const rect = img.getBoundingClientRect()
  if (rect.width <= 0 || rect.height <= 0) return
  const relX = Math.max(0, Math.min(1, (event.clientX - rect.left) / rect.width))
  const relY = Math.max(0, Math.min(1, (event.clientY - rect.top) / rect.height))
  const x = Math.round(relX * vpWidth.value)
  const y = Math.round(relY * vpHeight.value)

  clickDot.value = { xPct: relX * 100, yPct: relY * 100, key: ++clickSeq }
  sending.value = true
  try {
    await api.interactCodexJob(props.jobId, { type: 'click', x, y })
    if (!unmounted && props.active) {
      setTimeout(() => void fetchFrame(false), 250)
      setTimeout(() => void fetchFrame(false), 750)
    }
  } catch (e) {
    if (!unmounted) ElMessage.error((e as Error).message)
  } finally {
    sending.value = false
  }
}

async function onScreenWheel(event: WheelEvent) {
  const img = imgRef.value
  if (!img || !props.active || sending.value) return
  const rect = img.getBoundingClientRect()
  if (rect.width <= 0 || rect.height <= 0) return
  const x = Math.round(Math.max(0, Math.min(1, (event.clientX - rect.left) / rect.width)) * vpWidth.value)
  const y = Math.round(Math.max(0, Math.min(1, (event.clientY - rect.top) / rect.height)) * vpHeight.value)
  try {
    await api.interactCodexJob(props.jobId, {
      type: 'wheel',
      x,
      y,
      delta_x: Math.max(-600, Math.min(600, event.deltaX)),
      delta_y: Math.max(-600, Math.min(600, event.deltaY))
    })
    if (!unmounted && props.active) {
      setTimeout(() => void fetchFrame(false), 250)
    }
  } catch {
    // Ignore transient scroll errors.
  }
}

async function sendText() {
  if (!textInput.value || sending.value || !props.active) return
  const payload = textInput.value
  sending.value = true
  try {
    await api.interactCodexJob(props.jobId, { type: 'key', text: payload })
    textInput.value = ''
    if (!unmounted && props.active) setTimeout(() => void fetchFrame(false), 250)
  } catch (e) {
    if (!unmounted) ElMessage.error((e as Error).message)
  } finally {
    sending.value = false
  }
}

async function sendKey(key: 'Enter' | 'Backspace' | 'Tab') {
  if (sending.value || !props.active) return
  sending.value = true
  try {
    await api.interactCodexJob(props.jobId, { type: 'key', key })
    if (!unmounted && props.active) setTimeout(() => void fetchFrame(false), 250)
  } catch (e) {
    if (!unmounted) ElMessage.error((e as Error).message)
  } finally {
    sending.value = false
  }
}

watch(
  () => [props.jobId, props.active] as const,
  ([id, active]) => {
    stopLoop()
    if (active && id) {
      void fetchFrame(true).then(() => scheduleNext(750))
    } else {
      revokeFrame()
    }
  }
)

onMounted(() => {
  if (props.active && props.jobId) {
    void fetchFrame(true).then(() => scheduleNext(750))
  }
})

onUnmounted(() => {
  unmounted = true
  stopLoop()
  revokeFrame()
})
</script>

<template>
  <div class="remote-panel">
    <div class="remote-bar">
      <div class="remote-status">
        <span class="live-dot" aria-hidden="true" />
        <strong>远程浏览器画面</strong>
        <span class="dim">直接点击画面完成人机验证，通过后自动继续</span>
      </div>
      <div class="remote-actions">
        <el-button size="small" :icon="Refresh" :loading="loadingFrame" @click="fetchFrame(true)">刷新画面</el-button>
      </div>
    </div>

    <el-alert v-if="screenError" type="warning" :closable="false" :title="screenError" style="margin-bottom: 10px" />

    <div class="remote-stage" @wheel.prevent="onScreenWheel">
      <img
        v-if="frameUrl"
        ref="imgRef"
        :src="frameUrl"
        alt="容器远程浏览器实时画面"
        class="remote-img"
        draggable="false"
        @click="onScreenClick"
      />
      <div v-else class="remote-placeholder">正在连接容器内浏览器画面...</div>
      <span
        v-if="clickDot"
        :key="clickDot.key"
        class="click-ripple"
        :style="{ left: `${clickDot.xPct}%`, top: `${clickDot.yPct}%` }"
      />
    </div>

    <div class="remote-keys">
      <el-input
        v-model="textInput"
        size="small"
        placeholder="如需输入文字，可在此发送至远程页面"
        @keyup.enter="sendText"
      />
      <el-button size="small" :disabled="!textInput || sending" @click="sendText">发送文字</el-button>
      <el-button size="small" :disabled="sending" @click="sendKey('Enter')">回车</el-button>
      <el-button size="small" :disabled="sending" @click="sendKey('Backspace')">退格</el-button>
    </div>
  </div>
</template>

<style scoped>
.remote-panel {
  border: 1px solid var(--el-color-warning-light-5);
  background: var(--el-bg-color);
  border-radius: 12px;
  padding: 12px 14px;
  margin-bottom: 14px;
}
.remote-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.remote-status {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 13px;
}
.live-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--el-color-warning);
  box-shadow: 0 0 0 4px var(--el-color-warning-light-8);
}
.remote-stage {
  position: relative;
  width: 100%;
  max-width: 920px;
  margin: 0 auto;
  border-radius: 8px;
  overflow: hidden;
  border: 1px solid var(--el-border-color);
  background: #111827;
  user-select: none;
}
.remote-img {
  display: block;
  width: 100%;
  height: auto;
  cursor: pointer;
}
.remote-placeholder {
  padding: 56px 16px;
  text-align: center;
  color: #d1d5db;
  font-size: 13px;
}
.click-ripple {
  position: absolute;
  width: 22px;
  height: 22px;
  margin-left: -11px;
  margin-top: -11px;
  border-radius: 50%;
  border: 2px solid var(--el-color-primary);
  background: rgba(16, 185, 129, 0.25);
  pointer-events: none;
  animation: ripple-fade 0.6s ease-out forwards;
}
@keyframes ripple-fade {
  from { transform: scale(0.5); opacity: 1; }
  to { transform: scale(1.8); opacity: 0; }
}
.remote-keys {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 10px;
}
.remote-keys :deep(.el-input) {
  flex: 1 1 200px;
}
</style>
