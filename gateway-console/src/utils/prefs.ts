import { ref, watch, type Ref } from 'vue'

const PREFIX = 'sakura.pref.'

export function loadPref<T>(key: string, fallback: T, validate?: (value: unknown) => value is T): T {
  try {
    const raw = window.localStorage.getItem(PREFIX + key)
    if (raw === null) return fallback
    const parsed: unknown = JSON.parse(raw)
    if (validate) {
      return validate(parsed) ? parsed : fallback
    }
    if (typeof parsed === typeof fallback) {
      return parsed as T
    }
  } catch {
    // Ignore storage errors (private mode / quota / malformed JSON).
  }
  return fallback
}

export function savePref<T>(key: string, value: T): void {
  try {
    if (value === undefined) {
      window.localStorage.removeItem(PREFIX + key)
    } else {
      window.localStorage.setItem(PREFIX + key, JSON.stringify(value))
    }
  } catch {
    // Ignore storage errors.
  }
}

export function usePersistedRef<T>(key: string, fallback: T, validate?: (value: unknown) => value is T): Ref<T> {
  const state = ref(loadPref<T>(key, fallback, validate)) as Ref<T>
  watch(state, val => savePref(key, val), { deep: true })
  return state
}
