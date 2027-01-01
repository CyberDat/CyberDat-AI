# Approval in Telegram on this PC

`telegram.py` is a pretend Telegram: the few addresses of the Bot API the service uses, their limits and errors, and the owner's chat as a page.
The service itself is the one of `ops/content-c2/telegram_approval.py`, the work of WordPress is `telegram-work`. Nothing leaves the PC.

```sh
QUEUE_PORT=8107 QUEUE_NAME=cyberdat-telegram-approval QUEUE_SEED=seed-one-button.php sh preview/queue/up.sh NEW_DIR/wp-content/plugins COMMIT
sh preview/telegram/up.sh NEW_DIR/wp-content/plugins
```

* the chat: http://127.0.0.1:8108/ — the buttons work, «Отключить связь» takes Telegram away, «×» deletes a message as the owner does. A message older
  than 48 hours cannot be deleted by the bot: `fetch('/age', {method: 'POST', body: '101'})` in the console of the page makes number 101 older;
  `/lose` with a number lets so many answers get lost after the work is done. The chat outlives a restart; `up.sh` empties it
* the queue: http://127.0.0.1:8107/wp-admin/admin.php?page=cyberdat-content

`COMMIT` is one that has this part, or 571bdc0 to try the package on it. An article without a translation comes after half an hour.
