/* [data-in-view]: waits with its result until half of it is seen, then CSS plays the one short reveal. Without this script
   or with reduced motion the finished result is simply there. */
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
  targets.forEach((target) => {
    target.classList.add('is-waiting');
    observer.observe(target);
  });
})();
