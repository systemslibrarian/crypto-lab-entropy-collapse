// The exhibit strip: a numbered jump menu to the five chapters and the Challenge, right under the
// Challenge callout. It replaces the chapter links that stood in the through-line list.

import { el } from './dom'

/** Every exhibit on the page, in page order; `id` is the section the link lands on. */
export const EXHIBITS = [
  { id: 'clone', title: 'Clone the machine, clone every secret' },
  { id: 'fork', title: 'fork() safety' },
  { id: 'entropy', title: 'Starve the seed, enumerate the key' },
  { id: 'reseed', title: 'The reseed that wasn’t' },
  { id: 'history', title: 'This already happened' },
  { id: 'challenge', title: 'Challenge' },
] as const

export function exhibitStrip(): HTMLElement {
  return el('nav', { class: 'exhibit-strip chapter-nav', 'aria-label': 'Exhibits' }, [
    el('ol', { role: 'list' }, EXHIBITS.map(({ id, title }, index) =>
      el('li', {}, [
        el('a', { class: 'exhibit-strip-item', href: `#${id}` }, [
          el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true' }, [String(index + 1).padStart(2, '0')]),
          ` ${title}`,
        ]),
      ]),
    )),
  ])
}

/** The strip underlines the exhibit being read: the last one whose top has passed just under the
 *  sticky top bar, where a strip link lands it (scroll-margin-top is 5rem). */
export function trackExhibitStrip(strip: HTMLElement): void {
  const links = Array.from(strip.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'))
  const targets = EXHIBITS.map(({ id }) => document.getElementById(id))
  let frame = 0
  const update = (): void => {
    frame = 0
    let current = -1
    targets.forEach((target, index) => {
      if (target && target.getBoundingClientRect().top <= 96) current = index
    })
    links.forEach((link, index) => {
      if (index === current) link.setAttribute('aria-current', 'true')
      else link.removeAttribute('aria-current')
    })
  }
  window.addEventListener(
    'scroll',
    () => {
      if (!frame) frame = requestAnimationFrame(update)
    },
    { passive: true },
  )
  update()
}
