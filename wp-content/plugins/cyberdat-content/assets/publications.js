/* Native form submission: the same capability, nonce, revision and slot checks apply to drag/drop. */
(() => {
  let dragged = null;
  const feedback = document.querySelector('.cdca-publication-feedback');
  document.querySelectorAll('.cdca-publication-card[draggable="true"]').forEach(card => {
    card.addEventListener('dragstart', event => {
      dragged = card;
      event.dataTransfer.effectAllowed = 'move';
      event.dataTransfer.setData('text/plain', card.dataset.job);
    });
    card.addEventListener('dragend', () => { dragged = null; });
  });
  document.querySelectorAll('.cdca-publication-drop').forEach(slot => {
    slot.addEventListener('dragover', event => { if (dragged) event.preventDefault(); });
    slot.addEventListener('drop', event => {
      event.preventDefault();
      if (!dragged) return;
      const form = dragged.querySelector('input[value="move"]')?.form;
      if (!form) return;
      const select = form.elements.slot;
      if (![...select.options].some(option => option.value === slot.dataset.slot)) return;
      select.value = slot.dataset.slot;
      if (feedback) feedback.textContent = 'Moving article to ' + slot.textContent;
      form.requestSubmit();
    });
    slot.addEventListener('click', () => {
      if (feedback) feedback.textContent = 'Choose this time from the article’s Move control: ' + slot.textContent;
    });
  });
})();
