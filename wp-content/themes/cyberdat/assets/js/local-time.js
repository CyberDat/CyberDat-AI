/* time[data-local-time]: the time of a story on the clock of the reader. The page comes with UTC and says so; without this
   script it stays that way. The words are written again only when they change, so a translated page is left alone. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else factory().start(root.document);
})(typeof self === 'undefined' ? this : self, () => {
  'use strict';
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  /** "Today 09:12", "Yesterday 18:30", then the date, as cyberdat_news_time() has it for UTC. */
  function words(time, now) {
    const clock = `${String(time.getHours()).padStart(2, '0')}:${String(time.getMinutes()).padStart(2, '0')}`;
    if (time.toDateString() === now.toDateString()) return `Today ${clock}`;
    if (time.toDateString() === new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1).toDateString()) return `Yesterday ${clock}`;
    const day = `${MONTHS[time.getMonth()]} ${time.getDate()}`;
    return time.getFullYear() === now.getFullYear() ? day : `${day}, ${time.getFullYear()}`;
  }

  function start(doc) {
    const said = new WeakMap();
    const write = () => {
      const now = new Date();
      for (const element of doc.querySelectorAll('time[data-local-time]')) {
        const time = new Date(element.dateTime);
        if (Number.isNaN(time.getTime())) continue;
        const text = words(time, now);
        if (said.get(element) === text) continue;
        said.set(element, text);
        element.textContent = text;
      }
    };
    write();
    setInterval(() => { if (!doc.hidden) write(); }, 60000);
    doc.addEventListener('visibilitychange', () => { if (!doc.hidden) write(); });
  }

  return { words, start };
});
