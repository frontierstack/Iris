import { useLayoutEffect, useRef, type RefObject } from 'react';

/** Open dialogs, oldest first. Only the one on top keeps the focus. */
const open: HTMLElement[] = [];

const TABBABLE = 'a[href], button, input, select, textarea, summary, [tabindex], [contenteditable="true"]';
function ends(box: HTMLElement): [HTMLElement, HTMLElement] {
  const all = [...box.querySelectorAll<HTMLElement>(TABBABLE)].filter((el) =>
    el.tabIndex >= 0 && !el.matches(':disabled') && el.getClientRects().length > 0);
  return [all[0] ?? box, all[all.length - 1] ?? box];
}

/** Tab stays inside a dialog that covers the page, and closing it puts the focus back where it was.
 *  Without it Tab walked on through the rows hidden behind the overlay. A detached window is not covered
 *  by the overlay, so focus that is already in one is left alone.
 *  `ref` needs tabIndex={-1}; it takes the focus on opening unless `first` or an autoFocus field does. */
export function useFocusTrap(ref: RefObject<HTMLElement>, active: boolean, first?: RefObject<HTMLElement>): void {
  // Read while rendering: an autoFocus field has already taken the focus by the time an effect runs.
  const was = useRef<{ active: boolean; focus: Element | null }>({ active: false, focus: null });
  if (active && !was.current.active) was.current.focus = document.activeElement;
  was.current.active = active;

  useLayoutEffect(() => {
    const box = ref.current;
    if (!active || !box) return;
    const before = was.current.focus as HTMLElement | null;
    if (!box.contains(document.activeElement)) first?.current?.focus();
    if (!box.contains(document.activeElement)) box.focus({ preventScroll: true });
    open.push(box);
    const on = (e: KeyboardEvent) => {
      if (e.key !== 'Tab' || e.defaultPrevented || open[open.length - 1] !== box) return;
      const at = document.activeElement;
      const inside = box.contains(at);
      if (!inside && at && at !== document.body) return;
      const [head, tail] = ends(box);
      if (inside && at !== (e.shiftKey ? head : tail) && !(e.shiftKey && at === box)) return;
      e.preventDefault();
      (e.shiftKey ? tail : head).focus();
    };
    window.addEventListener('keydown', on);
    return () => {
      window.removeEventListener('keydown', on);
      open.splice(open.indexOf(box), 1);
      const at = document.activeElement;
      if (before?.isConnected && (!at || at === document.body || box.contains(at))) before.focus({ preventScroll: true });
    };
  }, [ref, active, first]);
}
