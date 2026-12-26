# CyberDat — Project Status (source of truth)

Обновлено: **26.12.2026**. Репозиторий: `CyberDat/CyberDat-AI`.
Текущий этап: **Content Agent C2 — реальный поток на staging**.
Рабочая ветка VPS: `feat/content-agent-c2-identity-flow`.

Перед работой прочитать этот статус, локальный `private-docs/BLUEPRINT.md`
(если есть) и документацию компонента. Завершение подтверждать кодом,
тестами и отчётом установки, а не старой перепиской. Правила работы —
в [AGENTS.md](../AGENTS.md).

## Совместимость admin callback — 26.12.2026

`cdca_auto_page` принимает аргумент WordPress hook (включая пустую строку),
а явно переданный объект используется только при `instanceof CDCA_C2_Auto_Import`.
Регрессия вызывает семь страниц через настоящий `do_action($hook, '')`
в изолированной WordPress/SQL-среде. Файлы контракта не меняются.
Состояние установки фиксируется отдельно, не выводится из наличия кода.

## Покрытие автоимпорта — 24.12.2026

**Подготовлено, не установлено.** Ветка `fix/c2-import-coverage` от `d699415`.
С 21.12 автоимпорт не создал ни одного задания.

| Прогон офлайн | `d699415` | новая ветка |
|---|---:|---:|
| 28 KEV, на которых шла разработка | 0 | 20 |
| 20 контрольных KEV | 1 | 10 |

[Таблицы, отказы и ограничения](content-agent-c2/STORY-ADMISSION-20261224.md).

- Реестр `c2-source-domains/5` **утверждён владельцем 24.12**:
  [список](content-agent-c2/SOURCE-DOMAINS-5.md).
- Второй источник: запись CVE, если её сделал сам производитель
  ([таблица CNA](content-agent-c2/CNA-RECORDS.md)).
- Отбор без словаря фраз. Нераскрытые детали статья называет прямо.
- Требования к двум источникам, robots, HTTPS и PID не изменены.
- Черновики воркера на контрольном наборе: прошёл 1 из 10, в основном
  из-за формы текста. Доработка: следующий раздел.

План: сначала обновить воркер (`fix/c2-import-coverage-worker`), затем плагин
и сетевой фильтр staging, затем включить адреса в «Story sources».
[Пакет установки и отката](../deploy/c2-import-coverage/README.md).

## Стиль статей для джуниоров, версия .15 — 27.12.2026

**PARTIAL. Подготовлено, не установлено, выбирает владелец: .15 или .14.**
Изменён только воркер: `b1d5316` (ветка `feat/writer-style-worker`). Тема
`6011d9d`, плагин `a0799a8` и договор `c786e05d676d0e0f` те же, что у .14.

- Три правки: кто под ударом отдельно от условия атаки, советы не теряются,
  «What this means» отвечает на оба вопроса.
- Экзамен на 10 запечатанных записях против .14: отказов 0, серьёзных ошибок
  0 и 0, путаницы 0 против 2, неверных терминов 0. Не сдан один пункт: в одной
  статье из десяти совет источника потерян (у .14 на ней же нет всего блока).
- [Цифры, причина, слабые места](content-agent-c2/WRITER-STYLE-20261226.md).

## Стиль статей для джуниоров — 26.12.2026

**PASS. Подготовлено, не установлено.** Ветки `feat/writer-style` (плагин и
договор) и `feat/writer-style-worker`, тема `6011d9d`, релиз
`c2-writer-style-20261226.14` поверх плагина `0ef52b5` и воркера `6591277`.
Пакеты .11, .12 и .13 отдельно не ставить.

- Экзамен на 12 запечатанных записях против .13: отказов 0, серьёзных ошибок
  3 против 4, неверных терминов 0, слепой читатель-джуниор выбрал новый стиль
  12 раз из 12. Меньше 300 слов вышло 7 статей из 12.
- Нет сценки «Imagine you»; «What to do» содержит только советы источника.
- Падавший время от времени тест найден и исправлен (ошибка в тесте).
- Слабое место: в 4 из 8 статей об уязвимостях строка «кто под ударом» путает
  жертву с условием атаки.
- [Что изменилось, цифры, слабые места](content-agent-c2/WRITER-STYLE-20261226.md),
  [установка с GitHub и откат](../deploy/c2-import-coverage/README.md).

## Новый писатель статей — 26.12.2026

**PASS. Подготовлено, не установлено.** Ветки `feat/writer-final` (плагин и
договор) и `feat/writer-final-worker`, тема `d8395e2`, релиз
`c2-writer-final-20261226.13` поверх плагина `0ef52b5` и воркера `6591277`.
Пакеты .11 и .12 отдельно не ставить.

- Экзамен на 32 запечатанных записях: отказов 0 против 7, серьёзных ошибок на
  25 парах 3 против 11, слепой читатель выбрал новую статью в 23 случаях из 25.
- Старый писатель и протокол 2.4 удалены из воркера отдельным коммитом.
- После любой поломки (Ollama, сеть, 503, сон, перезагрузка) работа
  продолжается сама, черновик один.
- [Как устроен, цифры, слабые места](content-agent-c2/WRITER-FINAL-20261226.md),
  [пакет, установка и откат](../deploy/c2-import-coverage/README.md).

## Простой писатель под страницу — 26.12.2026

**Заменён новым писателем (раздел выше).** PARTIAL, не устанавливался. Ветки `feat/simple-writer` (код
`77341b6`) и `feat/simple-writer-worker`, тема `d8395e2`, релиз
`c2-bulletin-identity-20261226.12`. Пакет .11 отдельно не ставить.

- Новый писатель: журналист, редактор, пять сверок кода. Одна статья за 7 секунд,
  отказов нет, статья ложится в принятую страницу.
- Слепое сравнение, 85 пар: читатель чаще выбирал новый (50 против 34), но
  серьёзных ошибок у него больше (21 против 11). Условие замены не выполнено.
- **Старый писатель остался и включён по умолчанию**, новый выключен. Решает
  владелец.
- [Как устроен, цифры, примеры ошибок](content-agent-c2/SIMPLE-WRITER-20261226.md),
  [пакет темы, плагина и воркера](../deploy/c2-import-coverage/README.md).

## Страница статьи по макету — 26.12.2026

**Подготовлено, не установлено.** Плагин `feat/article-page` (код `ccbcc36`),
воркер `feat/article-page-worker` (`11d6279`), тема `feat/article-page-theme`
(`d8395e2`), релиз `c2-bulletin-identity-20261226.11`.

- Статья выглядит как утверждённый макет: In 30 seconds, шаги атаки
  карточками, таблица версий, галочки, сведения справа.
- Шаги даёт один маленький вызов после готовой статьи. Главный промпт, объём и
  проверки фактов прежние. Из 78 черновиков: 50 с карточками, 27 с красным
  блоком, 1 только с абзацем.
- Тема 1.6: заголовки `#a9e6ea`, на Home подсвечен только Home, в Threat signals
  сначала продукт, первыми записи CISA KEV.
- Порядок установки: тема, плагин, воркер.
  [Пакет плагина и воркера](../deploy/c2-import-coverage/README.md).
- [Как устроено, цифры и ограничения](content-agent-c2/ARTICLE-PAGE-20261226.md).

## Расследования: даты и общие итоги — 26.12.2026

**Подготовлено, не установлено.** Ветки `feat/c2-investigations-dates` (код
`912260d`) и `feat/c2-investigations-dates-worker` (`6591277`), релиз
`c2-bulletin-identity-20261225.10`. Релизы .9, .8, .7, .6 и .5 остаются запасными.

- Первая строка называет только издание и день публикации. Код период атаки
  не считает.
- Дата в тексте: только из факта вендора и в том же смысле. «In total»: только
  если вендор называет это общим итогом.
- 30 уже открытых постов прошли все. Новых постов не было.
- **Автоимпорт расследований выключен.** Включает только владелец.
- Установка одним архивом `c2-drafts-20261225.10.zip`:
  [порядок, проверка, откат](../deploy/c2-import-coverage/README.md).
- [Что изменилось, было и стало](content-agent-c2/INVESTIGATIONS-DATES-20261226.md).

## Расследования: одна атака на статью — 25.12.2026

**Подготовлено, не установлено. PARTIAL.** Ветки
`feat/c2-investigations-one-attack` (код `bf2255c`) и
`feat/c2-investigations-one-attack-worker` (`284a3db`), релиз
`c2-bulletin-identity-20261225.9`. Релизы .8, .7, .6 и .5 остаются запасными.
Статьи об уязвимостях не менялись.

- Каждый факт привязан к одной атаке отчёта, остальные атаки в статью не
  попадают. Нет главной атаки: отказ с причиной.
- 25 изданий вместо пяти, шесть не подошли. Адреса для сетевого фильтра
  лежат в пакете.
- Контроль: 5 новых постов от 5 изданий прошли все, атаки нигде не смешаны.
  В трёх статьях по одной серьёзной ошибке, все о датах и сроках.
- **Автоимпорт расследований выключен.** Включает только владелец.
- Установка одним архивом `c2-drafts-20261225.9.zip`:
  [порядок, проверка, откат](../deploy/c2-import-coverage/README.md).
- [Результаты, таблица изданий, что исправлять](content-agent-c2/INVESTIGATIONS-ONE-ATTACK-20261225.md).

## Расследования вендоров и 300 слов — 25.12.2026

**Подготовлено, не установлено. PARTIAL.** Ветки
`feat/c2-vendor-investigations` (код `e19d0e0`) и
`feat/c2-vendor-investigations-worker` (`7de30d3`), релиз
`c2-bulletin-identity-20261225.8`. Релизы .7, .6 и .5 остаются запасными.

- Статьи об уязвимостях: от 300 слов, без раздела «How the attack works»
  не проходят. Старые наборы: 78 из 83, как раньше.
- Второй поток: собственные расследования изданий из списка владельца,
  одного источника хватает. Для остальных тем правило двух источников прежнее.
- Один прогон на 5 новых постах: прошли 3, серьёзные ошибки в 2 из них.
  Статья сливает в одну разные атаки из одного отчёта.
- **Автоимпорт расследований выключен, включать его рано.** Включает
  только владелец.
- Установка одним архивом `c2-drafts-20261225.8.zip`:
  [порядок, проверка, откат](../deploy/c2-import-coverage/README.md).
- [Результаты и что исправлять](content-agent-c2/INVESTIGATIONS-REPORT-20261225.md),
  [устройство потока](content-agent-c2/INVESTIGATIONS.md).

## Конкурс промптов и правки данных — 25.12.2026

**Подготовлено, не установлено. PARTIAL.** Ветки `fix/c2-one-prompt-2`
(код `acbf63b`) и `fix/c2-one-prompt-2-worker` (`38de17c`), релиз
`c2-bulletin-identity-20261225.7`. Релизы .6 и .5 остаются запасными.

- Шесть промптов и две доработки не превзошли нынешний. Он и остаётся, с
  двумя заменами владельца.
- Тексты стали живее от правок кода: круг исправлений больше не портит
  хороший первый вариант, сверка понимает бытовые слова.
- Старые наборы: 78 из 83. Новые KEV: 5 открыто, 2 стали статьями, обе
  прошли. Большинство статей короче 450 слов.
- Пять расследований вендоров написаны на пробу. Правило импорта не
  менялось, в отчёте описано, что для них нужно.
- Установка одним архивом `c2-drafts-20261225.7.zip`:
  [порядок, проверка, откат](../deploy/c2-import-coverage/README.md).
- [Таблицы, промпт, контроль, что дальше](content-agent-c2/PROMPT-CONTEST-20261225.md).

## Один промпт на весь рассказ — 25.12.2026

**Подготовлено, не установлено. PARTIAL.** Ветки `fix/c2-one-prompt`
(код `83d97ac`) и `fix/c2-one-prompt-worker` (`e8961d4`), релиз
`c2-bulletin-identity-20261225.6`. Релиз .5 остаётся запасным.

- Весь рассказ пишет один вызов с одним промптом. Факты, условия, версии и
  шаги даёт код. Пять причин прошлого круга исправлены в данных.
- Слепой читатель предпочёл новые тексты в 9 из 9 старых статей. Старые
  наборы: прошло 72 из 75.
- Новый набор 10 KEV: 8 статей, прошли 6. В трёх есть место, вводящее в
  заблуждение. Перед публикацией каждый черновик читает человек.
- Установка одним архивом `c2-drafts-20261225.6.zip`:
  [порядок, проверка, откат](../deploy/c2-import-coverage/README.md).
- [Промпт, проверки, результаты, что дальше](content-agent-c2/ONE-PROMPT-20261225.md).

## Последний круг черновиков и пакет установки — 25.12.2026

**Подготовлено, не установлено. PARTIAL.** Ветки `fix/c2-draft-final`
(код `cb10b95`) и `fix/c2-draft-final-worker` (`c1f3611`), релиз
`c2-bulletin-identity-20261224.5`. Заменяет релизы .2, .3 и .4 той же задачи.

- «could/may/potentially» сохраняется везде, «upcoming» не считается вышедшим
  исправлением, потерянный шаг производителя останавливает импорт.
- Старые наборы: прошло 60 из 63. Новый набор 20 KEV: 12 статей, прошли все 12.
- Цель «0 ошибок факта» не достигнута: независимый читатель нашёл
  вводящие в заблуждение места в 5 из 12 новых статей. Перед публикацией
  каждый черновик читает человек.
- Установка одним архивом `c2-drafts-20261224.5.zip`:
  [порядок, проверка, откат](../deploy/c2-import-coverage/README.md).
- [Круги, результаты и что исправлять дальше](content-agent-c2/FINAL-DRAFTS-20261225.md).

## Полезные и живые черновики — 24.12.2026

**Подготовлено, не установлено. PARTIAL.** Ветки `fix/c2-draft-useful`
(код `6432732`) и `fix/c2-draft-useful-worker` (`253da81`), релиз
`c2-bulletin-identity-20261224.4`. Заменяет релизы .2 и .3 той же задачи.

- Шаги производителя дословно и полностью, живая сценка по условиям этой
  уязвимости, 450 слов или метка `SHORT_ON_FACTS`, без добивки.
- Контрольный набор 20 KEV: 10 статей, прошло 8, повторов 0, ошибок факта 2
  (FortiMail: выпуск ещё не вышел и потерян обходной путь; Brotli: заголовок
  сильнее источника).
- [Что сделано и результаты](content-agent-c2/USEFUL-STORIES-20261224.md).

## Точность фактов и форма черновиков — 24.12.2026

**Подготовлено, не установлено.** Ветки `fix/c2-draft-accuracy` (от `079ec53`)
и `fix/c2-draft-accuracy-worker` (от `e0ba7b5`), релиз
`c2-bulletin-identity-20261224.3`. Правила отбора статей не менялись.

- Кто что подтвердил, проверяет контракт: эксплуатацию подтверждает CISA
  (или производитель, если он сам об этом пишет), исправление только
  производитель, срок только CISA.
- Имя директивы CISA пишется точно или не пишется вовсе.
- Исправление без надёжного номера версии: одна фиксированная фраза
  и ссылка на источник. Таблица, которая противоречит сама себе, не выходит.
- Обложка: одна дополнительная починка только этого поля, обрезать нельзя.
- Новый контрольный набор: 20 CVE, 11 статей, прошло 9 черновиков, без ошибок
  факта 8. **PARTIAL**: у Apache Roller в таблице неверная исправленная версия.
- [Что сделано и результаты](content-agent-c2/DRAFT-ACCURACY-20261224.md).

## Точные факты групп — 23.12.2026

Подготовлена opt-in capability `group_cve_facts` для 2.5: серверные факты по
каждому CVE и буквальная общая версия для заголовка. Старый worker без capability
получает прежний brief/hash. Новый вариант хранится отдельно и привязан к аренде;
исходные snapshots не переписываются. [Контракт](content-agent-c2/GROUP-CVE-FACTS.md).
Приёмка CI и установки фиксируется в отчёте; Python-воркер обновляется отдельно.

## Расширение совместимости входа — 23.12.2026

Подготовлено расширение протокола 2.5 `WORKER_INPUT_UNREADABLE`: возврат
одной зарезервированной попытки, исключение по worker/build/input, N=3 отказа
за скользящие сутки → HOLD и Telegram. Замороженные снимки, версии и прежние
коды отказов сохраняются. Python-воркер требует отдельного обновления; старый
воркер продолжит прежнее поведение. Проверки CI и установки фиксируются
в отчёте релиза; эта запись сама по себе не подтверждает установку.
[Контракт расширения](content-agent-c2/WORKER-INPUT-UNREADABLE.md).

## Подтверждённое состояние на 22.12.2026

- **Протокол 2.5**, групповые задания: один бюллетень/продукт может
  объединять несколько CVE; идентичность и evidence проверяются по целевым
  CVE. Совместимость с ранее созданными заданиями сохраняется.
- Автоимпорт отбирает статьи консервативно: правило Blueprint,
  достаточное evidence и минимум две независимые организации-источника.
  Неоднозначные случаи остаются карточками. Лимит — 6 новых заданий/сутки,
  дедупликация — 14 дней; предусмотрены аудит решения и утренняя сводка.
  Текущие режимы очереди/импорта проверять в админке: этот документ
  не является командой включить, остановить или повторить задания.
- Редакционный путь: черновик → выбор фона → сборка и утверждение обложки
  → утверждение статьи владельцем. Работают версии черновиков,
  предпросмотр WordPress и библиотека логотипов. Выбор фона или постановка
  в очередь сами по себе не означают утверждения статьи.

## Большой снимок evidence — afb300e3

Установлен `afb300e360fb8f69949bd2fe0da31e4b135ba804`:
админка ошибочно читала сохранённый input 94 368 байт через лимит
входящего запроса 65 000 байт, что давало `REQUEST_TOO_LARGE`,
«Frozen evidence unavailable» и затем fatal в Editorial cover.
Чтение сохранённого снимка использует нормативный `job_bytes=240000`;
лимит входящих запросов не расширен. Сверки job/input/evidence hashes
сохранены, подмена снимка не допускается. Отсутствие evidence блокирует
форму обложки понятным сообщением, без fatal. Изоляция ошибок карточек
сохраняет доступ к остальным заданиям.

[CI исправления evidence — PASS](https://github.com/CyberDat/CyberDat-AI/actions/runs/50871989377).

## Библиотека логотипов

Каталог: **323 вендора; 107 логотипов утверждено владельцем** по проверке
22.12.2026. Остальные записи не считаются утверждёнными логотипами.
Поиск идёт фоновыми ограниченными пачками: официальный источник,
затем закреплённая библиотека Simple Icons. В галерее видны источник
и лицензия; есть пакетное утверждение. До утверждения владельцем
логотип не используется на обложке. Неоднозначные домены не угадываются;
фото и иллюстрации статьи не заменяют логотип.

## Мониторинг — 6d9e30aa

На staging установлен **`6d9e30aa5d746bc08921576f0cc4d3f08e5d2348`**;
SHA256 плагина 500/500, четыре PHP-FPM проверки и живой цикл мониторинга PASS.

Две тревоги `CAPACITY_UNAVAILABLE` из примеров владельца вызвала
конкуренция сводки и автоимпорта за advisory lock. Теперь занятый lock —
`busy/skipped`, а реальные ошибки БД/ресурсов продолжают вызывать тревогу.
Сторож пробуждения учитывает аутентифицированные обращения, heartbeat
и действующую аренду. Пропуск — после 12 минут окна плюс 15 минут запаса;
для окон 06:30/12:30/18:30 Europe/Berlin это 06:57/12:57/18:57.
Тихие часы сохраняются: утреннее сообщение откладывается до 07:00.
Вне окна, при свежем контакте или действующей аренде тревоги нет.
Дедупликация — 6 часов; после возвращения — одно сообщение о восстановлении.
Контракт и worker не менялись.

[CI мониторинга — PASS, включая gitleaks](https://github.com/CyberDat/CyberDat-AI/actions/runs/51134664241).
[Правила мониторинга](content-agent-c2/WAKE-ALERTS.md).

## Текущие ограничения

- Подтверждена staging-среда; production и main не изменялись.
- Автопубликаций нет. Выпуск через слоты не включать без команды владельца;
  тестовые слоты «STAGING TEST · Release blocked» не являются разрешением
  выпуска. Задания #14–#19, решения и тестовые слоты защищены от
  несогласованных изменений.
- Проверки источников, robots, HTTPS/allowlist/SSRF, PID и фактов остаются
  обязательными. Отсутствующий текст бюллетеня нельзя считать прочитанным;
  `link_only` не даёт фактов. Недостаточное evidence не превращается в статью.
- Автоматическая проверка не заменяет редактора и не гарантирует истинность
  текста. Иллюстрации, обложки и логотипы требуют решения владельца.
- `private-fixtures/`, `private-docs/`, `pilot5-private/` и полные сторонние
  тексты/snapshots не публикуются в репозитории. Публичные тесты используют
  синтетические/разрешённые короткие фикстуры; manifest может содержать SHA256.
- Backup и проверка восстановления обязательны перед установкой.
  Режимы очереди, активные аренды и статусы заданий — динамические данные,
  их нужно сверять отдельно без claim и несогласованных изменений.

## История до текущего этапа

Ниже — исторические записи с исходной областью приёмки. Старые ограничения
и отметки PENDING не описывают текущее состояние C2; они не означают
повторного разрешения на установку или изменение других компонентов.

## Content evidence Stage 1.1 accepted with limits — 2026-11-11 05:32:30 UTC

**Overall PARTIAL; implementation and staging backend checks PASS.** Branch `feat/cyberdat-content-agent-0.9.0`; initial implementation `44c96f8fe0b581483cd0913298d54b6890f0037a`, followed by final provenance/redaction/restore-harness hardening in the acceptance commit. Installed file hashes are recorded in [acceptance evidence](../deploy/content-0.9.0-stage1.1/acceptance-2026-11-11.json); source files match that manifest.

Deployed: compatible `cyberdat-content-brief/2`, retained attribution/academic/CVE metadata and field provenance, content availability levels, depth-scoped sufficiency gate, separate `stg_cdca_enrichments`/`stg_cdca_evidence`, opt-in bounded CLI enrichment and editor inspection. Research's handoff/1 and collectors are unchanged; no automatic enrichment scheduler was installed. Existing mock1/version1 retained; no real item selected and no WordPress post created or modified.

Tests PASS:25 existing Content DB +24 evidence DB checks in TEMPORARY tables;8 Python worker cases (v1/v2, real generation disabled);3 menu/access lifecycle cases;20 pure contract/network-policy checks. Four real inputs used only as read-only local-enrichment fixtures. Three live retrieval cases: two gained CISA/KEV evidence; arXiv robots denied retrieval, existing abstract retained. Repeat processing sent no additional HTTP requests. Crossref without abstract blocks generation; actual CVE/CVSS/CWE and a grouped real topic were checked.

Authenticated Content/Research queues, homepage, Threat Intelligence and Tools HTTP200; Basic Auth401, worker-key403 and noindex PASS. SQL Dashboard equality NVD4052/KEV1779; posts61 and original mock job/version unchanged. Two checked logs show no new indicators. Research/timer/public theme/SEO/config and production file hashes unchanged; no production database operations.

Backup `/var/backups/cyberdat-staging/content-evidence-1.1-20261111T050721Z`: gzip integrity, private file restoration/hash comparison and restoration of all four original Content tables into TEMPORARY tables with full-column hashes PASS. No destructive rollback or live SQL restore.

**Limits:** full article/paper extraction is not established; only summaries/abstracts and bounded CISA excerpts are available. Scientific deep analysis remains blocked; no semantic truth guarantee or real model generation. Five sources deferred by the two-source network budget in one topic. Non-allowlisted extraction is denied. Actual browser/keyboard/mobile and home-PC worker acceptance UNVERIFIED. No GPU/LLM, new service, collector/timer change, Social Agent or automatic publication. [Full report and real redacted brief](../deploy/content-0.9.0-stage1.1/README.md). Work stops here.

## Content evidence Stage 1.1 preparation — 2026-11-11

Authorized no-GPU/no-LLM implementation on `feat/cyberdat-content-agent-0.9.0`, based on `a04d21be8d768fba6ca9abd911a75220528bb47b`. Installed Content/Research hashes and SQL schemas matched the prior audit. Backup `/var/backups/cyberdat-staging/content-evidence-1.1-20261111T050721Z`; gzip and private archive restore/hash checks PASS.

Implemented brief/2 with retained provenance/academic/CVE metadata, two additive evidence tables, bounded opt-in enrichment, conservative content levels, template/depth sufficiency gate, admin evidence details and v1/v2 mock compatibility. Research collectors/timers, source payloads, editorial decisions, public theme/SEO and production are outside the change. Existing mock job1/draft1 is retained.

Candidate tests: pure contracts/policy, 8 Python worker cases, 3 installed-core menu cases; 25 existing Content DB cases and23 new evidence DB cases pass. Four real inputs are read-only; writes use TEMPORARY fixture tables. Live robots policy correctly denies arXiv API retrieval; existing abstracts remain usable. Initial CISA HTML marker mismatch was observed in a bounded test and the extractor was adapted to article/main excerpts without claiming full text. Deployment and final HTTP/regression acceptance still PENDING at this preparation commit. [Design/limits](../deploy/content-0.9.0-stage1.1/README.md).

## Content Agent Stage 1 accepted — 2026-11-10 18:53:33 UTC

**PASS for the authorized no-GPU/no-LLM preparation and staging mock acceptance.** This does not accept a real home-PC/LLM publishing pipeline. Branch: `feat/cyberdat-content-agent-0.9.0`. Runtime base `727b56be04f590e65ca7b967838cd753ef38b8f9` plus menu fix `e045209582fb3eb1d48a82e7ed350502f753294f`. Backup: `/var/backups/cyberdat-staging/content-0.9-20261110T181827Z`.

Implemented: separate Content plugin/tables, read-only selected-evidence adapter, all requested queue statuses, versioned JSON drafts, audit, deduplication, leases/retry, capability/nonce/revision checks, five English templates, traceability/structure/CVE checks and an outbound HTTPS Python mock worker. Mock-only is enforced on both sides; drafts never enter WordPress posts. Research collection remains independent of LLM. No source, collector or timer changes.

Owner-confirmed: 25 Content TEMPORARY-table checks, existing Research tests, 11 discovery checks, read-only handoff with zero real selected items, one actual authenticated HTTPS mock worker cycle on VPS, and one saved TEST job 1 / version 1 in `draft_ready`. Offline 12-suite batch and three installed-core menu lifecycle cases pass. The menu-order continuation patched only Content admin registration priority and completed acceptance without reinstall, migration or another mock run.

Content Queue and Research Queue return HTTP 200 after the existing admin login. Worker key denial 403, anonymous protection 401, noindex, existing public routes, SQL Dashboard comparison and checked logs pass. WordPress posts remain 61. Research/timer/config/theme fingerprints unchanged; production not modified. Observed versions: WordPress 7.1.4, PHP 8.4.27. [Final evidence and architecture](../deploy/content-0.9.0/README.md).

**UNVERIFIED:** actual home-PC worker/Windows ACL, existing Ollama availability/models/GPU presence, real browser Content Queue interaction and real-model factual/injection quality. These were not run; no model was loaded/downloaded and no home connection or public Ollama port was configured. Next steps require separate authorization; work stops after Stage 1. Research 0.8.2's older PARTIAL limitations remain historical facts, not silently resolved by Content work.

## Content Stage 1 installation continuation (history) — 2026-11-10

Owner deployment created backup `/var/backups/cyberdat-staging/content-0.9-20261110T181827Z` and installed the standalone Content plugin/schema. PASS: 25 Content temporary-table checks, existing Research/discovery integration tests, read-only handoff (`selected_count=0`), actual HTTPS mock worker claim/submission and saved TEST job 1/version 1. No real Research selection or model run.

The final smoke test stopped at the Content Queue admin page. Confirmed menu registration order bug: at priority 10, Content's submenu may be registered before Research's parent, causing WordPress to record/check different hook names. A focused installed-core lifecycle test reproduces the bug; priority 20 for the Content submenu passes both loading orders and preserves unauthorized denial. A one-file finish controller is prepared; live admin/protection/regression completion remains PENDING. Original runtime commit `727b56be04f590e65ca7b967838cd753ef38b8f9`; no reinstall, migration, fixture generation or collector/timer changes are required for continuation.

## Content Agent 0.9.0 — Initial preparation (history), 2026-11-10

The owner's new specification authorizes Content Queue and mock worker preparation; older statements that Content work is not authorized are historical. Research remains partially accepted with documented source/coverage limits; no collector, source, timer, public design, Analytics or SEO change is part of this stage.

Architecture analysis completed: Research's private CLI handoff is read-only, limited to editor-selected unchanged evidence. A separate staging-only Content plugin adds isolated queue/version/audit/worker tables, capability/nonce/revision-protected human transitions, a private authenticated HTTPS pull endpoint and a standard-library Python worker. Mock-only is enforced by both sides; real research jobs cannot be generated. Drafts live outside WordPress posts, with no publication operation. Five English editorial templates, evidence traceability, known-CVE and structure checks are prepared; semantic truth still requires human review.

Offline implementation/tests are prepared. Staging backup, additive schema, temporary-table integration tests and the exact worker's mock HTTPS round trip remain **PENDING** until owner-run acceptance succeeds. Home-PC transport, existing Ollama/model inventory and GPU presence are **UNVERIFIED**; no accessible home address/private connection was configured. No model was downloaded or run.

See [Stage 1 architecture and deployment](../deploy/content-0.9.0/README.md). Work is on a dedicated Content feature branch based on final Research status `b8807a0bc140a0792b6d6c4f08552331c885a0ca`. No production change.

## Final stabilization acceptance — 2026-11-10 17:44:28 UTC

**PARTIAL; runtime deployment and bounded integration/regression checks PASS.** 29/45 channels have real persisted records (12 new); 8 BLOCKED and 8 UNSUPPORTED have specific reasons in the [final stabilization report](../deploy/research-0.8.2/stabilization-2026-11-10.md).

Runtime commit: `411341bf67d3717ad4de8c054ec0d141109767b4`.
Branch: `feat/cyberdat-research-agent-0.8.1`.
Backup: `/var/backups/cyberdat-staging/research-stabilization-20261110T171824Z`.

Latest proof: **552 discovery publications** (News 87, Technical Research 294, Papers 171), zero duplicate source-ID groups, Dashboard SQL match, all six timers active. KEV: 1773. NVD: 3688, HTTP 200 success **17:40:40 UTC**, error cleared, cursor 100, completed checkpoint **10:19:05 UTC** preserved. The bounded window and historical coverage remain partial. Crossref automatic progress from 129 to 134 to 150 records, cursor 175 to 200 to 225, proves scheduled continuation after deployment; no manual sync was run.

Sophos remains at zero records with `transport` and advanced retry/backoff state; it is not CONNECTED. Low-level errno was not persisted, so the exact cause is UNVERIFIED. First 4h/24h recurrence of every new source, long-term load/growth and whole-corpus classification/grouping precision remain UNVERIFIED. No further deployment was performed for observation. Real SAP merge/split/merge and preservation of both publications PASS. Derived metadata was updated for 327 records while preserving manual decisions and source dates; no LLM was used.

Resources during deployment: load 0.26, available RAM 2.04 GiB, Research tables 32.41 MiB; this was not a stress or long-term test. Research Queue login, capability/nonce fixtures, SQL Dashboard, protected routes and unchanged public theme/Analytics/config/timers PASS. No automatic publication or production changes. Work stops with documented limitations; Content/Social/Ollama and subsequent stages were not started.

### Previous observations (history)

## Latest observation — 2026-11-10 17:28:11 UTC

**PARTIAL.** Post-deployment Crossref recurrence confirmed: success17:20:09 UTC, count129→134, cursor175→200. Discovery total now536 (News87, Research294, Papers155); duplicate source IDs0; SQL Dashboard matchtrue; six timers active.

**NVD current error** `nvd_pagination_changed` at17:25:08; last success17:15:37, 3688 records. Unchanged collector detects different totalResults for the same window and restarts only the page ledger/cursor (now0), preserving completed checkpoint10:19:05 UTC and all stored records. Old/new totals were not logged. Retry due17:30:08. No 429 evidence or collector change. Sophos0/transport has not yet retried; oldest-due NVD consumed17:25 cycle. 29 CONNECTED means proven persistence, not all currently healthy. Await one later read-only retry observation; no manual sync/redeploy. See [observation evidence](../deploy/research-0.8.2/stabilization-observation-2026-11-10.json).

## Stabilization deployed — 2026-11-10 17:19:50 UTC

**Overall PARTIAL; staging deployment/integration/protection checks PASS.** Runtime commit `411341bf67d3717ad4de8c054ec0d141109767b4`, branch `feat/cyberdat-research-agent-0.8.1`. Backup `/var/backups/cyberdat-staging/research-stabilization-20261110T171824Z`.

**29/45 channels** now have real persisted records (12 newly connected); 8 BLOCKED and 8 UNSUPPORTED have explicit reasons. Sophos staging transport error remains in normal backoff/retry; no weakened fetch protection. Three discovery streams: News 87, Technical Research 294, Papers 150 (**531** total), zero duplicate source IDs. Full channel reasons and evidence: [stabilization record](../deploy/research-0.8.2/stabilization-2026-11-10.md).

NVD recovered automatically: 3688 records, HTTP 200 last success 17:15:37 UTC; checkpoint 10:19:05 UTC, pending cursor600. KEV1773 verified 17:18:32 UTC. Healthy-overdue dispatcher gap fixed without timer or collector changes. v2 classification derivations applied to 327 records, preserving manual decisions/source dates; this does not mean 327 labels were wrong. Real SAP publication merge/split/merge PASS; publications retained. Two correlated topics exist, only the named SAP pair has a documented real-event evidence review.

SQL Dashboard, existing Research Queue login, Basic Auth/noindex, unchanged public theme/Analytics/config/timers and no post publication PASS. Prior Edge admin/browser checks remain valid for unchanged UI. Resources modest (load0.26, available RAM2.04GiB, Research tables32.41MiB); long-term growth/load UNVERIFIED. Crossref/news recurrence observed; first post-deployment cycles of newly added long-interval feeds and Sophos recovery remain UNVERIFIED. Production not modified. No Content/Social/Ollama started.

## Earlier verified staging state (history) — 2026-11-10

**Research Agent 0.8.2: PARTIAL.** Controlled live ingestion and all database integration tests completed successfully on staging. Persisted: 50 news, 120 technical research records and 42 papers (21 arXiv + 21 Crossref), across 12 new sources. Five existing collectors remain healthy; public Dashboard matches SQL and protected theme/Analytics/config/timer hashes are unchanged. No automatic publication or production change.

Actual all-source queue: 5684 records at 2026-11-10T15:34:31Z; no duplicate source-ID groups. 212 discovery topics, zero multi-publication live groups in this batch; grouping is fixture-tested, not falsely claimed demonstrated on real related stories.

Backup: `/var/backups/cyberdat-staging/research-0.8.2-20261110T151206Z`. Runtime release `ec8be39b8210580e201b4a4ac8956fc4be3f2bb8` with orchestration/fixture continuation commits documented in [acceptance evidence](../deploy/research-0.8.2/acceptance-2026-11-10.md).

Still UNVERIFIED: real new-source scheduled recurrence, browser interaction with the expanded admin UI, long-term load. 28 other source channels remain blocked/disabled, including OpenAlex/Semantic Scholar and unverified conference endpoints. No Content Agent, Social Agent, n8n or LLM started.

## Preparation history — current authorized specification, 2026-11-10

The owner's Research Agent 0.8.2 specification supersedes the older stage numbering below. This phase extends Research Agent only; Content Agent, Social Agent, n8n and LLM workflows are not authorized.

Verified preparation:
- Read this document from `main` and inspected the existing 0.8.1 collectors, secure client, store, queue, audit and dispatcher.
- Working branch: `feat/cyberdat-research-agent-0.8.1`; baseline `e6744f179d7d31ed62f0116fca5d1387b4fe8ad9`.
- New source catalog, metadata parsers, deterministic classification, topic correlation, academic identifiers, queue/registry admin and additive table migration prepared locally.
- Real public endpoint/parser verification includes news, technical research, arXiv and Crossref. This is NOT staging persistence or ACTIVE-source evidence.
- Offline discovery and existing Research/Threat Pulse/Dashboard/Analytics regression tests pass.
- Staging database fixture tests, live persistence, actual source counts, deployment, resource impact and scheduled recurrence remain UNVERIFIED until owner-run privileged verification completes.
- Owner-run staging application on 2026-11-10 created `/var/backups/cyberdat-staging/research-0.8.2-20261110T151206Z` and exchanged the plugin code, then stopped at the first migration command. The deploy script used hyphens while the actual WP-CLI registers underscore subcommand names. No discovery source was enabled by this run.
- A tested resume-only launcher corrects those two command names in memory, preserving the original pinned bundle and backup. Staging database integration and live acceptance remain unverified. No production or timer changes.
- Threat Analytics UX 2.1 currently works in supplied browser checks. Earlier intermittent absence of the period model remains unexplained; not claimed fixed by this phase.

See [Research Agent 0.8.2](../deploy/research-0.8.2/README.md) for source catalog, limitations and staged acceptance procedure.

Next concrete action: execute the prepared staging-only, backup-first deployment through the owner's interactive sudo session, then inspect its safe evidence. Do not label 0.8.2 complete before all mandatory streams persist real records and queue/scheduler checks pass.

## Historical status before the new 0.8.2 specification (user-confirmed)
- VPS / WordPress / infrastructure: completed.
- Base SEO stage 0.7: completed.
- Research Agent stage 0.8.1: **NOT completed**. Current task is to further configure the Research Agent to **collect source articles and cybersecurity news/materials**, not just CVE records.
- Content Agent stage 0.8.2: not started / awaiting Research Agent completion.
- Social Agent: planned, not started.
- Threat Intelligence Dashboard and browser-based Tools: planned extensions; do not distract from current stage.

## Current work: Research Agent
Goal: reliably collect relevant source articles and news for editorial processing.
Remaining tasks to validate and implement:
- Review existing n8n/Research Agent workflows and source integrations before modifying anything.
- Ingest full article content where lawful/available, along with title, source URL, publisher, publication date, summary and attribution; preserve links to originals.
- Deduplicate stories; categorize and prioritize; handle fetch failures and missing data.
- Queue structured research items for future Content Agent.
- Test with real samples; inspect logs and ensure staging changes do not accidentally publish to production.
- Keep human approval mandatory for all published content.

## Project architecture / constraints
- CyberDat.eu: English-language cybersecurity news, analysis, Guides, Learning, Threat Intelligence and Tools.
- WordPress on VPS; custom lightweight dark theme; GitHub + CI/CD; staging -> production; backups and MFA.
- Research Agent -> Content Agent (local Ollama) -> Social Agent -> human approval before publication.
- Future tools: see the approved Stage 0.9 roadmap below. Sensitive user inputs must be processed client-side with privacy tests.
- Future threat dashboard: CISA KEV, NVD, FIRST EPSS, interactive filtering and local JSON upload.
- Prioritize one task at a time; avoid expanding MVP prematurely.

## Approved future roadmap — Stage 0.9: AI Security & Security Tools
Status: **PLANNED; not started**. Do not move from Research Agent 0.8.1 until the current editorial-agent work is completed and confirmed.

Execution order:
1. **0.9.1 Log Anonymizer** — `/tools/log-anonymizer`: browser-side redaction of logs/secrets; clearly warn that detection is not exhaustive.
2. **0.9.2 Indirect Prompt Injection Payload Sanitizer & Detector** — `/tools/prompt-sanitizer`: client-side signature checks for role spoofing and suspicious instructions; bounded Base64/hex/zero-width/spacing normalization; show findings and allow reviewable sanitization. Untrusted-content delimiters are not a security guarantee; avoid claiming fully safe automatic sanitization. SEO topics: online prompt injection sanitizer, sanitize logs for LLM, RAG prompt injection detector.
3. **0.9.3 Living off the Land Command Analyzer** — `/tools/lolbas-analyzer`: static PowerShell/Bash analysis; do not execute submitted commands; cite LOLBAS and relevant references.
4. **0.9.4a System Prompt & Agent Leak Inspector** — `/tools/agent-leak-inspector`: five-dimension heuristic review (prompt exposure, instruction hierarchy, jailbreak resilience, structured-output boundaries, tool/data isolation) and 10 locally generated adversarial test ideas for authorized systems. Do not present a heuristic score as proven resilience or send sensitive system prompts to third parties. SEO topics: system prompt security audit, test system prompt leakage, LLM jailbreak analyzer.
5. **0.9.4b MCP Security & Policy Checker** — `/tools/mcp-security-checker`: static analysis of MCP configuration/manifests and tool descriptions, risky shell/tool permissions, wildcards and overly broad access; suggest least-privilege patches with manual review. Static checks cannot prove absence of RCE or privilege escalation. SEO topics: MCP security audit, model context protocol security, AI agent manifest validator.
6. **0.9.5 OT / IoT Dork Helper** — `/tools/ot-dork-helper`: authorized perimeter audit query helper for Shodan/Censys, without facilitating indiscriminate targeting of exposed industrial systems.

Shared acceptance requirements:
- Separate indexable tool URLs with useful explanations, examples, internal links and accurate structured metadata.
- Process pasted prompts, logs and manifests locally in the browser; no telemetry of submitted sensitive content; test privacy claims.
- Versioned rules, transparent limitations, safe input/output handling, bounded parsing and tests with benign/adversarial fixtures.
- Copy/export where appropriate, mobile and keyboard accessibility, CI/CD checks, human review before deployment.
- No user-supplied code/commands executed as part of static inspection.

## Historical next action (superseded by the current specification)
Inspect the current Research Agent implementation/workflow and identify why it is not yet collecting article content. Then configure and test one source end-to-end.

## Session log
- 2026-11-09: Approved three additional AI Security tools and Stage 0.9 execution order; planning only, no implementation started.
- 2026-11-09: User corrected project status: work is still on Research Agent 0.8.1, specifically configuring article/news collection. Established this status document to avoid outdated roadmap assumptions.

## End-of-session update template
Date:
Stage:
Completed and tested:
Changes / commit / workflow:
Issues / blockers:
Next single action:


## Continuation — 2026-11-10: discovery fixture evidence

The owner confirmed additive schema version 1 and successful legacy temporary-table integration tests. The new discovery suite passed idempotency, canonical aliases, event preservation, independent-CVE separation and manual classification retention, then correctly rejected a stale fixture hash (`source_changed_reload`). The fixture had cached its hash before restoring the original source ID after an alias test.

Fix scope: refresh the fixture hash before positive approval and explicitly retain the negative stale-form rejection test. Runtime evidence/hash checks are unchanged. Resume snapshots the previous fixture under the existing private backup and updates that one test file with exact old/new checksum checks. No source was enabled; the diagnostic reported real queue count 5472 both before and after. Remaining tests/live persistence are still UNVERIFIED until resume succeeds.

## Subsequent scheduler/browser evidence — 2026-11-10

At 15:46:22 UTC, the read-only observer showed Crossref had automatically advanced 21→44 records and offset 25→50, with last success 15:45:10 UTC matching the dispatcher timer's 15:45:03–15:45:11 run. One new-source automatic continuation is therefore confirmed; recurrence of all sources remains unverified. Scientific records increased to 65, total discovery records to 235, with zero duplicate source-ID groups. NVD separately reported a transport error with backoff; no checkpoint reset was performed.

The owner-run Edge check passed login, all three stream filters, source HTTPS links, scientific metadata presence, Crossref DOI search, pagination and a 45-row Source Registry. Zero runtime JS exceptions; ten network console entries were all `secure.gravatar.com / net::ERR_BLOCKED_BY_CLIENT`, produced by the test harness's deliberate external-resource blocking. No external avatar access is enabled by the correction.

A genuine admin-layout overflow was detected at 768 px (not at 320 px). A scoped Research Queue/Source Registry stylesheet and asset hook are prepared and offline-tested, with backup-first staging patch and browser recheck still pending. The public theme/Analytics are not modified. Overall remains PARTIAL until admin layout verification completes and remaining limitations are recorded.

## Admin asset delivery continuation — 2026-11-10

Owner-run admin UI update created `/var/backups/cyberdat-staging/research-admin-ui-20261110T160728Z`, then failed CSS HTTP verification. Read-only inspection confirmed the newly created plugin `assets` directory was mode 0700: explicit mkdir mode 0755 had been narrowed by the controller's umask 077. Existing Nginx rules do not deny this CSS path. The dedicated public stylesheet directory must be 0755 for Nginx traversal; private paths remain unchanged.

A pinned continuation validates the existing backup/release, directory owner, sole CSS file and exact hashes, records previous mode privately, changes only this directory to 0755, then runs existing UI verification. It does not reapply code, migrate data, alter sources/timers or change production. Verification and browser layout acceptance remain pending.

## Owner-confirmed browser acceptance — 2026-11-10

The admin asset permission continuation passed: only the dedicated public CSS directory changed to 0755; existing administrator login/Research Queue HTTP 200, unchanged public theme/other Research code/protected configuration/timers and production HTTPS 200 were verified. UI backup: `/var/backups/cyberdat-staging/research-admin-ui-20261110T160728Z`.

The updated Windows Edge run completed PASS. Confirmed: News/Research/Papers filters, bounded rows, HTTPS source links, scientific metadata presence, actual Crossref DOI search, server pagination, 45 Source Registry rows, and no recorded horizontal overflow at 768/320 px. No unexpected console errors or runtime exceptions; deliberately harness-blocked Gravatar avatars remain separately classified, without enabling external requests. Login succeeded and Threat Pulse 2.1 served its valid period model.

Screenshots/report: `C:\Users\CyberDat\CyberDat-research-0.8.2-browser-20261110T161210Z`. Automated browser checks passed; screenshots have not been independently visually reviewed here. The helper did not change editorial statuses, classifications, event groups or source settings. Those write operations are database/capability/nonce fixture-tested, not real-browser mutation-tested.

Controlled MVP ingestion and read-only browser acceptance: PASS. Overall phase remains PARTIAL: 17 working channels versus 45 configured; blocked academic/vendor channels remain explicit, only Crossref automatic continuation has been observed for the new sources, long-term load and complete historical coverage are not claimed. No subsequent agent phase started.
