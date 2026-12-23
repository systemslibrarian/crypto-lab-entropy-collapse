import './style.css'
import { hero, intro, throughLine } from './ui/intro'
import { clonePanel } from './ui/clonePanel'
import { entropyPanel } from './ui/entropyPanel'
import { forkPanel } from './ui/forkPanel'
import { reseedPanel } from './ui/reseedPanel'
import { historyPanel } from './ui/historyPanel'
import { exhibitStrip, trackExhibitStrip } from './ui/strip'
import { createGuidedTour } from './ui/tour'
import { el } from './ui/dom'

const app = document.getElementById('app')
if (!app) throw new Error('#app mount point missing')

const challengeCallout = el('aside', { class: 'challenge-callout', 'aria-label': 'Challenge entry' }, [
  el('a', { href: '#challenge' }, ['🎯 Challenge — write your own attack in Python and measure it →']),
])
const challengeShell = el('section', {
  id: 'challenge',
  class: 'panel challenge-shell',
  'aria-labelledby': 'challenge-shell-title',
  tabindex: '0',
}, [
  el('h2', { id: 'challenge-shell-title' }, ['Challenge']),
  el('p', { class: 'challenge-loading' }, ['Loading the Python workspace…']),
])

const strip = exhibitStrip()

// Render order matches the chapter numbering, the strip and the through-line: 1..5.
app.append(
  hero(),
  challengeCallout,
  strip,
  intro(),
  throughLine(),
  clonePanel(),
  forkPanel(),
  entropyPanel(),
  reseedPanel(),
  historyPanel(),
  el('p', { class: 'not-this', style: 'margin-top:1.5rem' }, [
    'Not production crypto — a teaching demo. All key material is generated per session, in memory, ' +
      'and is never stored or transmitted. What’s real: the SHA-256 / HMAC / HMAC_DRBG implementations ' +
      '(checked against NIST and RFC test vectors) and every recovery you run against them. What’s ' +
      'modelled: VM snapshots and boot-time entropy, both labelled where they appear.',
  ]),
)

const tour = createGuidedTour()
document.getElementById('start-tour')?.addEventListener('click', () => tour.start())

const constructionNote = document.createElement('div');
constructionNote.innerHTML = `<section class="research-context" id="rbg-constructions" style="padding:1.25rem;margin-top:1.5rem;line-height:1.7"><h2>Connect source evidence to RBG construction</h2><p><a style="color:inherit;text-decoration:underline" href="https://systemslibrarian.github.io/crypto-lab-drbg-arena/#construction-context">DRBG Arena’s 90C class chooser</a> distinguishes RBG1 external one-time initialization, RBG2 entropy-backed DRBGs, RBG3 full-entropy constructions and same-platform RBGC trees. These names describe system requirements, not certification of this browser model. Preserve source-health and entropy-accounting evidence; conditioning or deterministic expansion cannot create entropy. See <a style="color:inherit;text-decoration:underline" href="https://csrc.nist.gov/pubs/sp/800/90/c/final" target="_blank" rel="noopener noreferrer">SP 800-90C final (25 September 2025)</a>. Reviewed 12 October 2026.</p></section>`;
app.append(constructionNote.firstElementChild!);
app.append(challengeShell)
trackExhibitStrip(strip)

// The workspace loads when a Challenge link is used or when a reader scrolls near the
// Challenge, Further reading or the footer: a reader who scrolls down must never meet a
// placeholder that does not load.
let nearChallenge: IntersectionObserver | undefined
let challengeMount: Promise<boolean> | undefined
function mountChallenge(): Promise<boolean> {
  if (challengeMount) return challengeMount
  challengeMount = import('./student-challenge').then(({ mountEntropyCollapseChallenge }) => {
    nearChallenge?.disconnect()
    challengeShell.replaceChildren()
    challengeShell.removeAttribute('aria-labelledby')
    mountEntropyCollapseChallenge(challengeShell)
    return true
  }, () => {
    challengeMount = undefined
    let alert = challengeShell.querySelector<HTMLElement>('.challenge-load-error')
    if (!alert) {
      alert = el('p', { class: 'challenge-load-error', role: 'alert' }, [])
      challengeShell.querySelector('.challenge-loading')?.remove()
      challengeShell.append(alert)
    }
    alert.textContent = 'The Challenge workspace could not be loaded. Check your connection and reload the page.'
    return false
  })
  return challengeMount
}

if ('IntersectionObserver' in window) {
  nearChallenge = new IntersectionObserver((entries) => {
    if (entries.some((entry) => entry.isIntersecting)) void mountChallenge()
  }, { rootMargin: '600px 0px' })
  for (const target of [challengeShell, document.getElementById('further-reading'), document.querySelector('footer')]) {
    if (target) nearChallenge.observe(target)
  }
} else {
  void mountChallenge()
}

function routeChallengeHash(): void {
  const legacy = location.hash === '#student-adversary' || location.hash === '#attack-challenge'
  if (legacy) history.replaceState(null, '', `${location.pathname}${location.search}#challenge`)
  if (legacy || location.hash === '#challenge' || location.hash.startsWith('#share=')) {
    // Scroll after mounting, so the page has its final height; on a failed load the alert is shown.
    void mountChallenge().then(() => challengeShell.scrollIntoView({ block: 'start' }))
    return
  }
  // The Further reading section's old address, kept for shared links.
  if (location.hash === '#lecture-reading') {
    history.replaceState(null, '', `${location.pathname}${location.search}#further-reading`)
  }
  const target = location.hash.length > 1 ? document.querySelector(location.hash) : null
  target?.scrollIntoView()
  // Further reading and Related demos stand below the Challenge, which loads when they come near
  // and pushes them down: go to the target again once the page has its final height.
  if (target && challengeShell.compareDocumentPosition(target) & Node.DOCUMENT_POSITION_FOLLOWING) {
    void mountChallenge().then(() => target.scrollIntoView())
  }
}

challengeCallout.querySelector('a')?.addEventListener('click', () => { void mountChallenge() })
window.addEventListener('hashchange', routeChallengeHash)
routeChallengeHash()
