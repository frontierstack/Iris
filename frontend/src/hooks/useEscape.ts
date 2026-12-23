import { useEffect, useRef } from 'react';

/** What is open, oldest first. One Escape closes one thing: the last one opened. Separate window
 *  listeners all fired, so dismissing a confirm dialog also closed the half-edited drawer under it. */
const open: object[] = [];

export function useEscape(active: boolean, onEscape: () => void, ignore?: (e: KeyboardEvent) => boolean): void {
  const latest = useRef({ onEscape, ignore });
  latest.current = { onEscape, ignore };
  useEffect(() => {
    if (!active) return;
    const me = {};
    open.push(me);
    const on = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || open[open.length - 1] !== me || latest.current.ignore?.(e)) return;
      latest.current.onEscape();
    };
    window.addEventListener('keydown', on);
    return () => {
      window.removeEventListener('keydown', on);
      open.splice(open.indexOf(me), 1);
    };
  }, [active]);
}
