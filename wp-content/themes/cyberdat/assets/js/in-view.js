/* [data-in-view]: waits until half of it is seen, then its CSS animations play once; mouse or keyboard focus plays them
   again. Without this script or with reduced motion the finished result is simply there. */
(() => {
  'use strict';
  const targets = document.querySelectorAll('[data-in-view]');
  if (!targets.length || !('IntersectionObserver' in window) || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      observer.unobserve(entry.target);
      entry.target.classList.replace('is-waiting', 'is-seen');
    }
  }, { threshold: 0.5 });
  const replay = ({ currentTarget: card, pointerType }) => {
    if (pointerType === 'touch' || !card.classList.contains('is-seen')) return;
    const all = card.getAnimations({ subtree: true }).filter((a) => a instanceof CSSAnimation);
    if (all.some((a) => a.playState !== 'finished')) return;
    all.forEach((a) => a.play());
  };
  const wait = (target) => {
    target.classList.add('is-waiting');
    observer.observe(target);
    target.addEventListener('pointerenter', replay);
    target.addEventListener('focusin', replay);
  };
  // Cards below the fold are prepared after the first paint, so they do not delay it.
  const [first, below] = [[], []];
  targets.forEach((target) => (target.getBoundingClientRect().top < innerHeight ? first : below).push(target));
  first.forEach(wait);
  requestAnimationFrame(() => setTimeout(() => below.forEach(wait)));
})();
