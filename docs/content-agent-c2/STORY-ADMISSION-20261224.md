# Записи CVE производителя и отбор без словаря фраз

Дата: 24.12.2026. Ветка `fix/c2-import-coverage`. Подготовлено, **не установлено**.

## Что изменилось

- **Новый источник:** запись CVE Program, только контейнер CNA. Заявлением производителя она считается, если CNA и есть этот производитель. Проверка идёт по постоянному номеру организации (`orgId`), а не по короткому имени: в записях имена пишутся иначе, чем в списке CNA. [Таблица соответствий](CNA-RECORDS.md).
- Записи MITRE, VulnCheck, GitHub, CERT и площадок bug bounty вторым источником не считаются.
- Бюллетень и запись одного производителя считаются одной организацией.
- **Что делать:** требуемое действие из CISA KEV и исправленная версия из официального источника.
- **Как работает атака:** описание производителя выбирается по месту в источнике (поле описания, раздел бюллетеня), словарь фраз больше не решает.
- Если описание состоит из одного предложения, статья обязана сказать в «What we don't know», что технические детали не раскрыты. То же с исправленной версией.
- Требование двух независимых организаций, HTTPS, лимиты, robots, PID и проверка фактов не изменены.

## 28 KEV, на которых шла разработка

`d699415` это версия до задачи, `f93f958` это версия утром 24.12. Статей: 0, 2, **20**. С данными CPE из NVD: 17.

| CVE | Продукт | `d699415` | `f93f958` | Стало | Причина |
|---|---|---|---|---|---|
| CVE-2026-156442 | Quantum CatDV | `ORIGIN_UNCERTAIN` | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания | запись CVE от MITRE, на странице Quantum этого CVE нет |
| CVE-2026-156441 | Quantum CatDV | `ORIGIN_UNCERTAIN` | `GROUP_MEMBER_WAITING` | `GROUP_MEMBER_WAITING` | вторая новость той же группы |
| CVE-2026-144980 | Six Apart Movable Type | `ORIGIN_UNCERTAIN` | карточка: нет описания, нет действия | карточка: нет описания | запись от JPCERT; бюллетень на японском |
| CVE-2026-125615 | Six Apart Movable Type | `ORIGIN_UNCERTAIN` | карточка: нет описания, нет действия | карточка: нет описания | запись от JPCERT; бюллетень на японском |
| CVE-2026-145459 | Apple iOS and iPadOS | `MULTIPLE_PRODUCTS` | карточка: нет действия | СТАТЬЯ | бюллетень и запись Apple, одна организация |
| CVE-2026-138442 | ServiceNow ServiceNow AI Platform | `ORIGIN_UNCERTAIN` | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись ServiceNow (SN) |
| CVE-2026-86934 | Claris FileMaker Server | `ORIGIN_UNCERTAIN` | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись Apple: Claris принадлежит Apple |
| CVE-2026-58073 | Veeam Service Provider Console | `ORIGIN_UNCERTAIN` | `GROUP_MEMBER_WAITING` | `GROUP_MEMBER_WAITING` | вошла в статью по CVE-2026-58072 |
| CVE-2026-58072 | Veeam Service Provider Console | `ORIGIN_UNCERTAIN` | карточка: нет действия | СТАТЬЯ | бюллетень Veeam; запись от HackerOne не считается |
| CVE-2026-41225 | F5 BIG-IP | `ORIGIN_UNCERTAIN` | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись F5 |
| CVE-2026-145705 | Microsoft Windows | карточка: один источник, нет описания, нет действия | карточка: нет описания, нет действия | СТАТЬЯ | запись Microsoft |
| CVE-2026-142383 | Fortinet FortiWeb | карточка: один источник, нет описания, нет действия | карточка: нет описания | СТАТЬЯ | бюллетень и запись Fortinet |
| CVE-2026-131524 | Cisco ASA и FTD | `MULTIPLE_PRODUCTS` | СТАТЬЯ | СТАТЬЯ | бюллетень и запись Cisco |
| CVE-2026-120017 | SAP NetWeaver AS ABAP and ABAP Platform | `MULTIPLE_PRODUCTS` | `BULLETIN_SCOPE_UNVERIFIED` | СТАТЬЯ | запись SAP |
| CVE-2025-54249 | Adobe Experience Manager | `ORIGIN_UNCERTAIN` | карточка: нет описания, нет действия | СТАТЬЯ | бюллетень и запись Adobe |
| CVE-2025-46337 | ADOdb ADOdb | `ORIGIN_UNCERTAIN` | карточка: нет описания | СТАТЬЯ | бюллетень на GitHub |
| CVE-2025-4576 | Liferay Portal and DXP | `MULTIPLE_PRODUCTS` | карточка: нет описания, нет действия | СТАТЬЯ | бюллетень и запись Liferay |
| CVE-2025-4388 | Liferay Portal and DXP | `MULTIPLE_PRODUCTS` | карточка: нет описания, нет действия | СТАТЬЯ | бюллетень и запись Liferay |
| CVE-2025-4123 | Grafana Grafana | `ORIGIN_UNCERTAIN` | карточка: нет описания | СТАТЬЯ | бюллетень и запись Grafana |
| CVE-2025-29927 | Vercel Next.js | `ORIGIN_UNCERTAIN` | СТАТЬЯ | СТАТЬЯ | бюллетень на GitHub; запись от GitHub не считается |
| CVE-2024-38474 | Apache HTTP Server | `ORIGIN_UNCERTAIN` | карточка: нет описания | СТАТЬЯ | бюллетень и запись Apache |
| CVE-2024-37152 | Argo Project Argo CD | `ORIGIN_UNCERTAIN` | карточка: нет описания | СТАТЬЯ | бюллетень на GitHub |
| CVE-2024-3157 | Google Chromium | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись Chrome |
| CVE-2024-25608 | Liferay Portal and DXP | `MULTIPLE_PRODUCTS` | карточка: нет описания, нет действия | СТАТЬЯ | бюллетень и запись Liferay |
| CVE-2023-45648 | Apache Tomcat | `ORIGIN_UNCERTAIN` | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись Apache |
| CVE-2022-32793 | Apple Multiple Products | `BULLETIN_SCOPE_UNVERIFIED` | `MULTIPLE_PRODUCTS` | `MULTIPLE_PRODUCTS` | KEV не называет продукт |
| CVE-2022-26771 | Apple Multiple Products | `BULLETIN_SCOPE_UNVERIFIED` | `MULTIPLE_PRODUCTS` | `MULTIPLE_PRODUCTS` | KEV не называет продукт |
| CVE-2022-0342 | Zyxel Multiple Firewalls | `FACT_AMBIGUOUS` | `MULTIPLE_PRODUCTS` | `MULTIPLE_PRODUCTS` | KEV не называет продукт |

## Контрольный набор: 20 других KEV

Набор выбран до правок по хэшу номера CVE из 47 новостей с 01.11, которых я раньше не открывал ([список и правило](CONTROL-SET-20261224.json)). Код заморожен и отправлен (`a2ef77a`) до первого открытия данных. Каждая новость считалась на следующий день после добавления в KEV.

Статей: 1, 1, **10 из 20**. Ещё 2 новости вошли в эти статьи как вторые CVE. С данными CPE: 8.

Самый первый прогон дал 3: стенд считал все новости на 24.12, и ноябрьские выпали из 30-дневного окна импорта. Исправлена дата в стенде, код не менялся.

| CVE | Продукт | `d699415` | `f93f958` | Стало | Причина |
|---|---|---|---|---|---|
| CVE-2026-146879 | Mitel MiCollab | СТАТЬЯ | СТАТЬЯ | СТАТЬЯ | бюллетень Mitel, два CVE |
| CVE-2026-146868 | Mitel MiCollab and MiVoice | `MULTIPLE_PRODUCTS` | `BULLETIN_SCOPE_UNVERIFIED` | `BULLETIN_SCOPE_UNVERIFIED` | бюллетень не называет оба продукта |
| CVE-2026-146859 | Mitel MiCollab | `GROUP_MEMBER_WAITING` | `GROUP_MEMBER_WAITING` | `GROUP_MEMBER_WAITING` | вошла в статью по CVE-2026-146879 |
| CVE-2026-142119 | ONLYOFFICE Workspace | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | своего CNA и бюллетеня в реестре нет |
| CVE-2026-52910 | Linux Kernel | `UNSUPPORTED_FACT_FORMAT` | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись Linux |
| CVE-2026-136716 | Drupal Core | `SOURCE_ORIGIN_INVALID` | `SOURCE_ORIGIN_INVALID` | `SOURCE_ORIGIN_INVALID` | ошибка кода: бюллетень и запись Drupal прочитаны, но группа не собралась |
| CVE-2026-133324 | Mitel MiCollab | карточка: нет описания | карточка: нет описания | СТАТЬЯ | бюллетень Mitel, два CVE |
| CVE-2026-133311 | Mitel MiCollab | `GROUP_MEMBER_WAITING` | `GROUP_MEMBER_WAITING` | `GROUP_MEMBER_WAITING` | вошла в статью по CVE-2026-133324 |
| CVE-2026-103406 | HPE Juniper Session Smart | `MULTIPLE_PRODUCTS` | `PRODUCT_NAME_TOO_LONG` | `PRODUCT_NAME_TOO_LONG` | имя семейства длиннее 40 знаков |
| CVE-2026-131914 | Idunno AntiCsrf | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | своего CNA и бюллетеня в реестре нет |
| CVE-2026-134624 | N-able MailAssure | `UNSUPPORTED_FACT_FORMAT` | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись N-able |
| CVE-2026-76466 | Cisco Expressway Series | карточка: один источник, нет описания, нет действия | карточка: нет действия | СТАТЬЯ | бюллетень и запись Cisco |
| CVE-2025-42884 | SAP NetWeaver | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись SAP |
| CVE-2026-90817 | REDCap | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | своего CNA и бюллетеня в реестре нет |
| CVE-2026-90436 | Apache Axis | `FACT_AMBIGUOUS` | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись Apache |
| CVE-2026-115731 | Perforce Puppet Enterprise | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись Perforce |
| CVE-2026-123039 | Check Point Multiple Products | карточка: один источник, нет описания, нет действия | `MULTIPLE_PRODUCTS` | `MULTIPLE_PRODUCTS` | KEV не называет продукт |
| CVE-2026-114713 | UnrealIRCd UnrealIRCd | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | своего CNA и бюллетеня в реестре нет |
| CVE-2026-124194 | Microsoft Office | `BULLETIN_SCOPE_UNVERIFIED` | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись Microsoft |
| CVE-2026-19868 | SonicWall SonicOS SSLVPN | карточка: один источник, нет описания, нет действия | карточка: один источник, нет описания, нет действия | СТАТЬЯ | запись SonicWall |

## Черновики воркера на контрольном наборе

По одному прогону на каждую из 10 статей, модель `gemma4:31b`, воркер `e0ba7b5`. Прошёл **1 из 10**. Тексты отказов проверены по источникам вручную.

| Новость | Код | Текст, который отклонён | Что это |
|---|---|---|---|
| SAP | `COVER_LINE_LENGTH` | Unintended JNDI provider access lets attackers modify server | длина |
| SAP | `TEXT_TRUNCATED` | …and the guide Forensics Triage Requirements | форма: нет точки в конце |
| Perforce | `TEXT_TRUNCATED` | …and the Forensics Triage Requirements | форма: нет точки |
| N-able | `TEXT_TRUNCATED` | …and the Forensics Triage Requirements | форма: нет точки |
| Mitel 146859/146879 | `TEXT_TRUNCATED` | …with the guide Forensics Triage Requirements | форма: нет точки |
| Cisco Expressway | `NUMERIC_IN_PROSE` | …CISA's BOD 26-04 Prioritizing Security Updates… | форма: цифры в названии директивы, факт верный |
| Apache Axis | `COVER_LINE_LENGTH` | Unauthenticated remote class instantiation in Apache Axis | длина |
| Microsoft Office | `CITATION_UNSUPPORTED` | Microsoft Office Outlook allows unauthorized spoofing | стиль: факт верный, слова далеки от источника |
| Microsoft Office | `UNKNOWN_NAME` ×4 | …because the product ui in Microsoft Office Outlook does not warn… | форма: имя есть в источнике, но не в списке имён |
| Microsoft Office | `TEXT_TRUNCATED` | …and Forensics Triage Requirements | форма: нет точки |
| Mitel 133311/133324 | `VERSION_OMITTED` | Mitel's MiCollab unauthenticated attacker could conduct authentication bypass | **факт**: читается так, будто уязвимы все версии |
| Mitel 133311/133324 | `UNBOUND_FACT` | Update to {{fixed_versions}} and apply mitigations… | **факт**: версия приписана CISA, а не Mitel |
| Linux | `CITATION_UNSUPPORTED` | Older builds of Linux have a reuseport race condition | **факт**: указанная фраза источника этого не говорит |
| Linux | `CITATION_UNSUPPORTED` | The sources list a stack trace including reuseport_select_sock… | форма: пересказан отладочный вывод |
| Linux | `STYLE_HOOK_PRODUCT` | Linux fixes reuseport cbpf prog after rcu grace period | стиль |
| Linux | `TEXT_TRUNCATED` | …and CISA's Forensics Triage Requirements | форма: нет точки |

Итог по 9 отказам: у 7 только стиль, длина или форма, у 2 есть ошибка факта (Mitel 133324, Linux). Чаще всего мешает одно и то же: в 6 черновиках из 9 фраза из CISA KEV без точки в конце.

**В прошедшем черновике SonicWall тоже есть ошибка факта**, и проверки её не поймали: «The developers have confirmed that attackers are already exploiting this weakness». Это сообщила CISA, а не разработчик. В пробном прогоне по F5 проверки пропустили служебную фразу модели «Wait, I should only return the requested fields…». Проверка владельцем остаётся обязательной.

## Найдено на контрольном наборе

Исправлено после измерения, потому что искажало факты. Число статей не изменилось, черновики не повторялись:

- Из описаний пропадали слова в угловых скобках (Apache Axis: `<detail>`, `<exceptionName>`).
- В таблицу версий Microsoft Office попал адрес вместо версии. Теперь такая таблица не строится.

Не исправлено, чтобы не подгонять код под контроль:

- **Drupal:** бюллетень и запись прочитаны, но новость отклонена с кодом `SOURCE_ORIGIN_INVALID`. С тем же кодом её отклоняет и `d699415`.
- **Mitel 133324:** строка таблицы «10.3.0.18 and earlier, исправлено в 10.3.0.18». На деле нужен отдельный патч к этой версии.
- **Linux:** часть описания это отладочный вывод ядра.
- **N-able:** предложение с номером версии `20261121.1943` не разобрано и выпало, поэтому статья без версии.

## Ограничения

- В 9 из 20 статей первого набора официальный текст говорит об исправлении, но версию нельзя надёжно взять в таблицу. Тогда статья не называет версию и не пишет, что она неизвестна.
- Исправленной считается верхняя граница «до версии X» из записи производителя, если запись не говорит обратного.
- С данными CPE часть новостей отклоняется как `PRODUCT_IDENTITY_CONFLICT`: NVD добавляет продукты других производителей (Debian, Siemens). Правило «разные производители: отказ» не изменено.
- Сайты и записи прочитаны с ПК владельца, не с VPS.
