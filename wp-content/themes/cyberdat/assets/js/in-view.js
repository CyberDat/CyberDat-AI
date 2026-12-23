/* Marks [data-in-view] once when it is first seen; CSS plays its one short reveal. Without JavaScript or with reduced motion everything is simply visible. */
(() => {
  'use strict';
  const targets = document.querySelectorAll('[data-in-view]');
  if (!targets.length || !('IntersectionObserver' in window) || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      observer.unobserve(entry.target);
      entry.target.classList.add('is-seen');
    }
  }, { threshold: 0.5 });
  targets.forEach((target) => observer.observe(target));
})();
