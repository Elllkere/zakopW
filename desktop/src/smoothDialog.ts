import { watch } from 'vue'
import { reducedMotion } from './motion'

// Observe the form, not the animated box. Closing a list or changing an
// editor field can change the natural height without resizing the window.
const cleanups = new WeakMap<HTMLElement, () => void>()
export const vSmoothDialog = {
  mounted(form: HTMLElement) {
    const box = form.closest('dialog')
    if (!box) return
    let last = 0
    let motion: Animation | undefined
    function reset() {
      motion?.cancel()
      motion = undefined
      last = 0
    }
    const observer = new ResizeObserver(() => {
      if (!box.open || !form.offsetHeight) return reset()
      const current = motion ? box.offsetHeight : last
      motion?.cancel()
      motion = undefined
      const next = box.offsetHeight
      last = next
      if (!current || Math.abs(current - next) < 2 || reducedMotion.value) return
      motion = box.animate(
        [
          { height: current + 'px', overflow: 'clip' },
          { height: next + 'px', overflow: 'clip' },
        ],
        { duration: 210, easing: 'cubic-bezier(.22,.7,.25,1)' },
      )
      motion.onfinish = () => {
        motion = undefined
      }
    })
    const stop = watch(reducedMotion, reset)
    observer.observe(form)
    box.addEventListener('close', reset)
    cleanups.set(form, () => {
      stop()
      observer.disconnect()
      box.removeEventListener('close', reset)
      reset()
    })
  },
  unmounted(form: HTMLElement) {
    cleanups.get(form)?.()
    cleanups.delete(form)
  },
}
