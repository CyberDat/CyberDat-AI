# Один промпт на весь рассказ, 25.12.2026

Ветки `fix/c2-one-prompt` (код `83d97ac`) и `fix/c2-one-prompt-worker` (`e8961d4`). Подготовлено, **не установлено**.
Релиз `c2-bulletin-identity-20261225.6`, правила `c2-story-derivation/5`, пакет `c2-drafts-20261225.6`. Пакет
`c2-drafts-20261224.5` остаётся запасным. Модель прежняя, gemma4:31b. Статус: **PARTIAL**.

## Что сделано

1. **Один промпт** (`story_prompt.txt`) пишет весь рассказ за один вызов. Убраны RULES, ANGLES, MOVES, SETUP, PLACES,
   `scene_item` и отдельный вызов сценки. Таблицы, версии, даты и шаги вставляет код.
   Контракт требует вызовы `plan`, `draft`, `verify`. `plan` пишет только слова на картинке и запасные заголовки, `draft` это рассказ,
   `verify` ничего не пишет, а сверяет каждое предложение с фактами. При ошибке тот же промпт уходит снова с её указанием, не больше двух раз.
2. **Пять причин** из FINAL-DRAFTS-20261225.md исправлены в данных: условия идут в MUST_SAY дословно и цитатой в статью, записи для
   программистов ядра не дают шагов, у релиза без своего исправления названы оба пути, совет называет продукт из таблицы (Chrome),
   инструкция «как проверить» больше не подписана «что нужно для атаки».
3. **Проверки старого рецепта** убраны, проверки фактов остались (списки ниже).

## Промпт

```text
You are a reporter who explains software flaws to people who use the
software but do not program. Tell it the way you would tell a friend
who runs this product: calm, concrete, in plain words.

Write these parts as one continuous story:
- headline: the product and what an attacker could do
- what_it_is: what people use the product for, and who runs it
- what_happened: the news itself in one or two sentences: the product by
  name, and close to the first line of FACTS
- how_attack_works: what the software should do, what it does
  instead, what the attacker gains
- scene: 80 to 150 words, starts with "Imagine you" and names the
  product. "You" is the person who would really run this product, at a
  small workplace with a face of its own. Show one job the product does
  there, how the flaw would touch that job, and what the effect named
  in FACTS would do to it, in your words, not in theirs. The attacker
  does and gets nothing that FACTS do not name.

Five rules:
1. Everything about the flaw comes from FACTS. If FACTS say "could", you
   say "could", in the scene as well.
2. Every line in MUST_SAY is told once, in your own plain words, with
   its full meaning.
3. Explain a technical word the first time you use it.
4. Say each thing once. When the facts run out, stop.
5. No versions, dates, CVE numbers or update advice: these are added
   later.

Two scenes in the right tone. Do not reuse their people or places, nor
those of ALREADY_USED:

"Imagine you run a company blog on Roller. You never needed XML-RPC, so
you switched it off in the admin panel and forgot about it. That is not
enough: older versions unpack incoming data before they check that
setting."

"Imagine you run a small hotel, and one MikroTik router carries
everything: guest Wi-Fi, bookings, the card terminal. It also has a
built-in speed test service, btest. You may have used it once, or never.
A stranger who can reach that service could crash the router without a
password. From the front desk it looks like an ordinary outage: the
Wi-Fi drops, the booking page stops loading, guests wait while the
terminal looks for a connection. You restart the router and blame the
provider."

PRODUCT: {product}
FACTS: {facts}
MUST_SAY: {conditions}
ALREADY_USED: {used}
Return JSON with the five parts.
```

Без данных 392 слова. Настройки: temperature 0.3, num_ctx 16384, до 2048 токенов ответа, без режима размышления. Температура 0.6 проверена на тех же десяти
статьях: сценки не лучше, вводящих в заблуждение мест 5 против 2. Поэтому осталась 0.3.
В примере про MikroTik исправлен факт: источник говорит «could crash», прежний текст говорил об этом как о свершившемся.

## Проверки

**Убраны (старый рецепт):** число и длина предложений в объяснении, сценка строго из 3–6 предложений (теперь 3–12), порядок шагов сценки
(`SCENE_SAME_MOVE`, `SCENE_SAME_OPENING`), обязательные слова в сценке, штампы (`SCENE_STOCK_PHRASE`, `SIMILE_STOCK`, `FILLER`), словарь терминов (`WORD_UNUSED`),
запрет терминов (`JARGON`, `SCENE_JARGON`), `EXPLAINER_NO_NAME`, `EXPLAINER_LONG`, `EXPLAINER_ABOUT_PRODUCT`, `BACKGROUND_OFF_TOPIC`, `FLAW_UNNAMED`, `POINTS_TO_NOBODY`, `SAID_BELOW`.

**Строже:** контракт сверяет с источниками и объяснение атаки, раньше только сценку; эффект, приписанный в конце предложения, должен быть в источнике.

**Изменён сам способ сравнения слов** (это не проверки рецепта, поэтому отдельно): больше слов считаются одинаковыми (stranger и attacker, folder и directory);
пояснение термина в скобках или тире не сравнивается, если в нём нет атакующего; слова о месте работы в сценке не считаются утверждением о дыре; имя с заглавных букв
разрешено, если оно так написано в официальном тексте; «without a password» разрешено, если источник говорит, что вход не нужен.

## Полировка на старых новостях

Читатель сравнивал версии вслепую, не зная, какая откуда. Первый читатель сообщил, что видел в своём контексте текст задания, поэтому его оценки интереса не вполне независимы.
Второму велено это не учитывать.

| Сравнение | Интересно | Узнаёт себя | Понятно | Вводит в заблуждение | Неточно | Предпочёл |
|---|---|---|---|---|---|---|
| Круг 1, было | 1,5 | 1,7 | 2,3 | 7 | 19 | 0 из 10 |
| Круг 1, стало (0.3) | 3,2 | 3,4 | 3,4 | 2 | 12 | 6 из 10 |
| Круг 1, стало (0.6) | 3,2 | 3,7 | 3,1 | 5 | 13 | 4 из 10 |
| Круг 2, было | 1,8 | 1,9 | 2,4 | 8 | 18 | 0 из 9 |
| Круг 2, стало | 3,4 | 3,8 | 3,6 | 6 | 12 | 9 из 9 |

После второго круга исправлены: выдуманный эффект в конце предложения, объяснение, которое обрывается на «should». Все 75 старых статей на замороженном коде: прошли 72 (96 %), валидатор плагина принял 72 из 72.

## Новый контрольный набор

10 из 19 неиспользованных KEV, первые по `sha256(e8961d4…:CVE)`: [CONTROL-SET-ONE-PROMPT-20261225.json](CONTROL-SET-ONE-PROMPT-20261225.json). Один прогон, код после него не менялся.
Остальные 9 не открыты. Статьями стали 8, карточками 2 (CVE-2026-64849 и CVE-2026-93616). Прошли 6 из 8, валидатор плагина 6 из 6.

| CVE | Продукт | Слов | Интересно | Узнаёт | Понятно | Вводит в заблуждение | Что не так |
|---|---|---|---|---|---|---|---|
| CVE-2026-133323 | Mitel MiCollab | 276 | 2 | 3 | 2 | 1 | объяснение начинается с «Instead», отказ телефонов подан как факт |
| CVE-2026-142748 | Microsoft .NET Framework | 412 | 3 | 3 | 3 | 1 | потеряно условие: только приложения ASP.NET с компиляцией на лету |
| CVE-2026-144435 | F5 AI Guardrails | 288 | 3 | 3 | 3 | 0 | настройка не названа |
| CVE-2026-55040 | Microsoft SharePoint | 281 | 3 | 4 | 3 | 0 | не сказано, что речь только о Server |
| CVE-2026-59310 | VMware vCenter | 349 | 3 | 3 | 3 | 1 | «bypass your security entirely» нет в источнике |
| CVE-2026-81963 | Microsoft Windows | 302 | 3 | 3 | 4 | 0 | в заголовке нет условия «есть учётная запись» |
| CVE-2026-109618 | PHP | 312 | | | | | отклонён: после удаления неверного предложения сценке не хватило слов |
| CVE-2026-33824 | Microsoft IKE | 332 | | | | | отклонён: название продукта не помещается в 40 знаков надписи на обложке |

Ни одну из шести читатель не опубликовал бы без правки: пять после небольшой, MiCollab нет.

## Что исправлять дальше

1. Надпись на обложке: название продукта длиннее 40 знаков отклоняет статью всегда.
2. «Grafana Image Renderer plugin» превращается в «Grafana plugin»: замена длинных имён продукта на короткое задевает имя дополнения.
3. Предложение, которое после удаления соседнего начинается с «Instead», убирать или брать из другой версии.
4. Условия «that allows runtime compilation» и «network access to vCenter» находить так же, как «only when».
5. Имя настройки в верхнем регистре (CAI_MODERATOR_…) вырезается из фактов как имя из кода, а читателю оно нужно для проверки: выводить цитатой.
6. «Fixed Version column of the Response Matrix found below»: ссылка производителя на то, чего на нашей странице нет.
