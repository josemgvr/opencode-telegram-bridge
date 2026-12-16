// The two local plugins can be loaded in separate module graphs in one server.
type Switch = { directory: string; sessionID: string; agent: string }
type Listener = (change: Switch) => void
const key = Symbol.for('opencode.telegram-bridge.model-switch.v1')
const registry = globalThis as typeof globalThis & { [key]?: Set<Listener> }
const listeners = registry[key] ??= new Set<Listener>()

export function subscribeSwitches(listener: Listener) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function notifySwitch(change: Switch) {
  for (const listener of listeners) {
    try { listener(change) } catch { /* Notification failures must not stop routing. */ }
  }
}
