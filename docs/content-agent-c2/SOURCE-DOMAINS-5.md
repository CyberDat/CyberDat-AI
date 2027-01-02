# Реестр source-domains/5: официальные адреса бюллетеней

Дата проверки: 24.12.2026. Статус: **утверждён владельцем 24.12.2026 целиком, не установлен**. Файл реестра: `schemas/content-agent-c2/identity/source-domains.json`.

После установки новые адреса выключены, их включают в меню «Story sources».

Отдельная строка реестра `cve-program` (`raw.githubusercontent.com` `/CVEProject/cvelistV5/main/cves/`) это записи CVE Program. Чьим заявлением считается запись, решает [таблица CNA](CNA-RECORDS.md).

## Адреса с условием (решение владельца, 02.01.2027)

Это общие правила, а не строки производителей. Адрес открывает запись CVE: номер выдала названная организация и ссылка стоит в самой записи. Если у сайта или проекта есть своя строка реестра, действует она, даже выключенная.

| id | Чьи страницы | Адрес | Условие |
|---|---|---|---|
| `github-advisory` | бюллетень самого проекта на GitHub | `github.com` `/<owner>/<repo>/security/advisories/GHSA-…` | номер выдал GitHub, в записи CVE vendor = owner и product = repo, ссылка есть в записи |
| `cisa-csaf` | CISA, та же организация, что у KEV | `raw.githubusercontent.com` `/cisagov/CSAF/develop/csaf_files/` | номер выдала CISA, ссылка есть в записи; вторым независимым источником не считается |

## Коротко

- В реестре /4 было 19 вендорских записей, в /5 их 78: добавлено 59.
- Из 59 новых адресов на реальных бюллетенях читаются 50, у 9 образец не прочитался (отдельная таблица).
- За 24 месяца (с 24.12.2024) в KEV 629 записей. На вендоров реестра приходится 410, на вендоров с читаемым бюллетенем 360.
- F5, ServiceNow, SAP и Claris из вашего списка **внести нельзя**: их сайты не отдают текст без JavaScript или запрещены robots. Зеркала вместо них не использованы.

## Как проверяли

Для каждого адреса взят бюллетень из ссылок KEV. Загрузка шла тем же кодом плагина: robots, HTTPS, точный host, узкий путь, переадресация только внутри host. «Читается» значит: из страницы получен текст, привязанный к этому CVE и продукту. Это не значит, что новость станет статьёй: остальные проверки не изменены.

Запросы шли с ПК владельца, а не с VPS. Сайт может ответить VPS иначе, поэтому после установки нужна проверка с VPS.

## Новые адреса, текст читается (50)

| id | Вендор | KEV за 24 мес. | Адрес | Пример бюллетеня | Результат |
|---|---|---:|---|---|---|
| `adobe` | Adobe | 11 | `helpx.adobe.com` `/security/products/` | [CVE-2025-54249](https://helpx.adobe.com/security/products/experience-manager/apsb25-90.html) | читается, 225 знаков |
| `adobe-trust` | Adobe | 11 | `www.adobe.com` `/trust/security/products/` | [CVE-2026-48356](https://www.adobe.com/trust/security/products/commerce/apsb26-73.html) | читается, 832 знаков |
| `apache-httpd` | Apache | 10 | `httpd.apache.org` `/security/vulnerabilities_` | [CVE-2024-38474](https://httpd.apache.org/security/vulnerabilities_24.html) | читается, 1213 знаков |
| `oracle` | Oracle | 9 | `www.oracle.com` `/security-alerts/` | [CVE-2026-46817](https://www.oracle.com/security-alerts/cspumay2026.html) | читается, 1511 знаков |
| `n-able` | N-able | 6 | `status.n-able.com` `/2025/` `/2026/` `/2027/` | [CVE-2026-86218](https://status.n-able.com/2026/09/06/n-central-2026-3-hotfix-4-cve-2026-86218/) | читается, 2406 знаков |
| `litellm` | BerriAI | 4 | `github.com` `/BerriAI/litellm/security/advisories/` | [CVE-2026-40217](https://github.com/BerriAI/litellm/security/advisories/GHSA-wxxx-gvqv-xp7p) | читается, 6490 знаков, строк версий 1 |
| `zyxel` | Zyxel | 4 | `www.zyxel.com` `/global/en/support/security-advisories/` | [CVE-2026-7273](https://www.zyxel.com/global/en/support/security-advisories/zyxel-security-advisory-for-stack-based-buffer-overflow-vulnerability-in-gs1900-series-switches-06-16-2026) | читается, 1718 знаков |
| `gitlab` | GitLab | 4 | `docs.gitlab.com` `/releases/patches/` | [CVE-2026-97229](https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-4-2-released/) | читается, 1212 знаков |
| `arista` | Arista | 4 | `www.arista.com` `/en/support/advisories-notices/security-advisory/` | [CVE-2026-114625](https://www.arista.com/en/support/advisories-notices/security-advisory/24838-security-advisory-0199) | читается, 5598 знаков |
| `freepbx` | Sangoma | 4 | `github.com` `/FreePBX/security-reporting/security/advisories/` | [CVE-2025-64328](https://github.com/FreePBX/security-reporting/security/advisories/GHSA-vm9p-46mv-5xvw) | читается, 7152 знаков, строк версий 1 |
| `papercut` | PaperCut | 4 | `www.papercut.com` `/kb/Main/` | [CVE-2023-2533](https://www.papercut.com/kb/Main/SecurityBulletinJune2023) | читается, 1551 знаков |
| `solarwinds` | SolarWinds | 4 | `www.solarwinds.com` `/trust-center/security-advisories/` | [CVE-2026-28318](https://www.solarwinds.com/trust-center/security-advisories/cve-2026-28318) | читается, 2544 знаков |
| `samsung-tv` | Samsung | 4 | `security.samsungtv.com` `/securityUpdates` | [CVE-2024-7399](https://security.samsungtv.com/securityUpdates) | читается, 152 знаков |
| `craftcms` | Craft CMS | 4 | `craftcms.com` `/knowledge-base/craft-cms-cve-` | [CVE-2025-32432](https://craftcms.com/knowledge-base/craft-cms-cve-2025-32432) | читается, 3388 знаков |
| `liferay` | Liferay | 3 | `liferay.dev` `/portal/security/known-vulnerabilities/` | [CVE-2025-4576](https://liferay.dev/portal/security/known-vulnerabilities/-/asset_publisher/jekt/content/CVE-2025-4576) | читается, 1037 знаков |
| `jetbrains-teamcity` | JetBrains | 3 | `blog.jetbrains.com` `/teamcity/` | [CVE-2026-136858](https://blog.jetbrains.com/teamcity/2026/12/cve-2026-136858) | читается, 4305 знаков |
| `geoserver` | OSGeo | 3 | `geoserver.org` `/vulnerability/` | [CVE-2026-120705](https://geoserver.org/vulnerability/2026/11/23/cve-update.html) | читается, 895 знаков |
| `geoserver-github` | OSGeo | 3 | `github.com` `/geoserver/geoserver/security/advisories/` | [CVE-2026-120705](https://github.com/geoserver/geoserver/security/advisories/GHSA-39mw-5chv-jh47) | читается, 2086 знаков, строк версий 3 |
| `mikrotik` | MikroTik | 3 | `mikrotik.com` `/supportsec/` | [CVE-2026-67279](https://mikrotik.com/supportsec/september-2026-vulnerability) | читается, 354 знаков |
| `connectwise` | ConnectWise | 3 | `www.connectwise.com` `/company/trust/security-bulletins/` | [CVE-2026-84869](https://www.connectwise.com/company/trust/security-bulletins/2026-09-08-screenconnect-bulletin) | читается, 9304 знаков |
| `dassault` | Dassault Systèmes | 3 | `www.3ds.com` `/trust-center/security/security-advisories/` | [CVE-2025-6204](https://www.3ds.com/trust-center/security/security-advisories/cve-2025-6204) | читается, 708 знаков |
| `sixapart` | Six Apart | 2 | `www.sixapart.jp` `/movabletype/news/` | [CVE-2026-125615](https://www.sixapart.jp/movabletype/news/2026/12/01-1100.html) | читается, 1230 знаков |
| `veeam` | Veeam | 2 | `www.veeam.com` `/kb` | [CVE-2026-58072](https://www.veeam.com/kb4893) | читается, 486 знаков |
| `whatsapp` | Meta Platforms | 2 | `www.whatsapp.com` `/security/advisories/` | [CVE-2026-23871](https://www.whatsapp.com/security/advisories/2026) | читается, 562 знаков |
| `ibm` | IBM | 2 | `www.ibm.com` `/support/pages/node/` | [CVE-2026-123218](https://www.ibm.com/support/pages/node/7295921) | читается, 4557 знаков |
| `ahsay` | Ahsay | 2 | `www.ahsay.com` `/en/company/announcements/` | [CVE-2026-105134](https://www.ahsay.com/en/company/announcements/patch-cve-105133-105134-update) | читается, 830 знаков |
| `grafana` | Grafana | 1 | `grafana.com` `/security/security-advisories/` | [CVE-2025-4123](https://grafana.com/security/security-advisories/cve-2025-4123/) | читается, 1096 знаков |
| `vercel-nextjs` | Vercel | 1 | `github.com` `/vercel/next.js/security/advisories/` | [CVE-2025-29927](https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw) | читается, 1036 знаков, строк версий 4 |
| `argo-cd` | Argo Project | 1 | `github.com` `/argoproj/argo-cd/security/advisories/` | [CVE-2024-37152](https://github.com/argoproj/argo-cd/security/advisories/GHSA-87p9-x75h-p4j2) | читается, 1277 знаков, строк версий 1 |
| `adodb` | ADOdb | 1 | `github.com` `/ADOdb/ADOdb/security/advisories/` | [CVE-2025-46337](https://github.com/ADOdb/ADOdb/security/advisories/GHSA-8x27-jwjr-8545) | читается, 846 знаков, строк версий 1 |
| `vite` | Vite | 2 | `github.com` `/vitejs/vite/security/advisories/` | [CVE-2026-140097](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) | читается, 7610 знаков, строк версий 5 |
| `typo3` | TYPO3 | 1 | `news.typo3.com` `/security/advisory/` | [CVE-2026-125160](https://news.typo3.com/security/advisory/typo3-core-sa-2026-029) | читается, 1909 знаков |
| `synology` | Synology | 1 | `www.synology.com` `/zh-tw/security/advisory/` `/en-global/security/advisory/` | [CVE-2024-10441](https://www.synology.com/zh-tw/security/advisory/Synology_SA_24_20) | читается, 341 знаков |
| `siemens` | Siemens | 1 | `productcert.siemens.com` `/productcert/html/ssa-` | [CVE-2026-110936](https://productcert.siemens.com/productcert/html/ssa-580366.html) | читается, 3035 знаков |
| `splunk` | Splunk | 1 | `advisory.splunk.com` `/advisories/SVD-` | [CVE-2026-20253](https://advisory.splunk.com/advisories/SVD-2026-0603) | читается, 2961 знаков |
| `trendmicro` | Trend Micro | 2 | `success.trendmicro.com` `/en-US/solution/KA-` | [CVE-2026-34926](https://success.trendmicro.com/en-US/solution/KA-0023430) | читается, 1055 знаков |
| `netscaler` | Citrix | 11 | `www.netscaler.com` `/blog/news/` `/blogs/20` | [CVE-2023-4966](https://www.netscaler.com/blog/news/cve-2023-4966-critical-security-update-now-available-for-netscaler-adc-and-netscaler-gateway/) | читается, 7340 знаков |
| `ms-msrc-blog` | Microsoft | 85 | `www.microsoft.com` `/en-us/msrc/blog/` | [CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) | читается, 4197 знаков |
| `redhat` | Red Hat | 2 | `access.redhat.com` `/security/cve/` `/errata/RHSA-` | [CVE-2015-5477](https://access.redhat.com/errata/RHSA-2015:1513.html) | читается, 13974 знаков |
| `starlette` | Kludex | 1 | `github.com` `/Kludex/starlette/security/advisories/` | [CVE-2026-48710](https://github.com/Kludex/starlette/security/advisories/GHSA-86qp-5c8j-p5mr) | читается, 2415 знаков, строк версий 1 |
| `kestra` | Kestra | 1 | `github.com` `/kestra-io/kestra/security/advisories/` | [CVE-2026-49869](https://github.com/kestra-io/kestra/security/advisories/GHSA-5vc5-wxxq-3fjx) | читается, 4307 знаков, строк версий 1 |
| `gitea` | Gitea | 1 | `github.com` `/go-gitea/gitea/security/advisories/` | [CVE-2026-60004](https://github.com/go-gitea/gitea/security/advisories/GHSA-rcr6-4jqh-j84m) | читается, 1646 знаков, строк версий 1 |
| `ray` | Ray-Project | 1 | `github.com` `/ray-project/ray/security/advisories/` | [CVE-2025-62593](https://github.com/ray-project/ray/security/advisories/GHSA-q279-jhrf-cc6v) | читается, 13560 знаков, строк версий 1 |
| `metabase` | Metabase | 1 | `github.com` `/metabase/metabase/security/advisories/` | [CVE-2026-72898](https://github.com/metabase/metabase/security/advisories/GHSA-vwf4-m7j8-wcjf) | читается, 1562 знаков |
| `tanstack-router` | TanStack | 1 | `github.com` `/TanStack/router/security/advisories/` | [CVE-2026-45321](https://github.com/TanStack/router/security/advisories/GHSA-g7cv-rxg3-hmpx) | читается, 8682 знаков, строк версий 1 |
| `marimo` | Marimo | 1 | `github.com` `/marimo-team/marimo/security/advisories/` | [CVE-2026-39987](https://github.com/marimo-team/marimo/security/advisories/GHSA-2679-6mx9-h9xc) | читается, 1694 знаков, строк версий 1 |
| `livewire` | Laravel | 1 | `github.com` `/livewire/livewire/security/advisories/` | [CVE-2025-54068](https://github.com/livewire/livewire/security/advisories/GHSA-29cq-5w36-x7w3) | читается, 6668 знаков, строк версий 1 |
| `n8n` | n8n | 1 | `github.com` `/n8n-io/n8n/security/advisories/` | [CVE-2025-68613](https://github.com/n8n-io/n8n/security/advisories/GHSA-v98v-ff95-f3cp) | читается, 1407 знаков |
| `gpustack` | GPUStack | 1 | `github.com` `/gpustack/gpustack/security/advisories/` | [CVE-2026-102895](https://github.com/gpustack/gpustack/security/advisories/GHSA-gj9m-f8ph-pmhr) | читается, 2519 знаков, строк версий 1 |
| `freeswitch` | SignalWire | 1 | `github.com` `/signalwire/freeswitch/security/advisories/` | [CVE-2026-116779](https://github.com/signalwire/freeswitch/security/advisories/GHSA-mg63-h38w-8p9p) | читается, 3475 знаков, строк версий 1 |

## Новые адреса, образец не прочитался (9)

Сайт официальный, robots разрешает, но из образца текст не получен. Включать по желанию: вреда нет, новость в таком случае останется карточкой.

| id | Вендор | KEV за 24 мес. | Адрес | Пример бюллетеня | Результат |
|---|---|---:|---|---|---|
| `zimbra` | Synacor | 9 | `wiki.zimbra.com` `/wiki/Zimbra_Security_Advisories` `/wiki/Zimbra_Releases/` `/wiki/Security_Center` | [CVE-2025-68645](https://wiki.zimbra.com/wiki/Security_Center) | страница открывается, но продукт назван иначе, чем в KEV |
| `checkpoint-psirt` | Check Point | 5 | `blog.checkpoint.com` `/security/` | [CVE-2026-50751](https://blog.checkpoint.com/security/check-point-releases-important-hotfix-for-vulnerabilities-in-deprecated-ikev1-vpn-protocol/) | страница открывается, но продукт назван иначе, чем в KEV |
| `langflow` | Langflow | 5 | `github.com` `/langflow-ai/langflow/security/advisories/` | [CVE-2026-33017](https://github.com/langflow-ai/langflow/security/advisories/GHSA-vwmf-pq79-vjvx) | образец отклонён проверкой на секреты и персональные данные |
| `wordpress` | WordPress | 4 | `wordpress.org` `/news/` | [CVE-2026-60137](https://wordpress.org/news/2026/07/wordpress-7-0-2-release/) | страница открывается, но продукт назван иначе, чем в KEV |
| `wordpress-github` | WordPress | 4 | `github.com` `/WordPress/wordpress-develop/security/advisories/` | [CVE-2026-87902](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-7hp8-65ch-5whp) | страница открывается, но продукт назван иначе, чем в KEV |
| `simplehelp` | SimpleHelp | 4 | `simple-help.com` `/security/` | [CVE-2026-48558](https://simple-help.com/security/simplehelp-security-update-2026-05) | страница открывается, но продукт назван иначе, чем в KEV |
| `craftcms-github` | Craft CMS | 4 | `github.com` `/craftcms/cms/security/advisories/` | [CVE-2025-23209](https://github.com/craftcms/cms/security/advisories/GHSA-x684-96hh-833x) | страница открывается, но продукт назван иначе, чем в KEV |
| `quantum` | Quantum | 2 | `www.quantum.com` `/en/service-support/downloads-and-firmware/catdv` | [CVE-2026-156442](https://www.quantum.com/en/service-support/downloads-and-firmware/catdv) | страница открывается, но этого CVE на ней нет |
| `collabora` | Collabora | 1 | `github.com` `/CollaboraOnline/online/security/advisories/` | [CVE-2026-110447](https://github.com/CollaboraOnline/online/security/advisories/GHSA-g3vx-3m76-fghh) | страница открывается, но продукт назван иначе, чем в KEV |

## Уже утверждённые адреса (19)

| id | Вендор | KEV за 24 мес. | Адрес | Пример бюллетеня | Результат |
|---|---|---:|---|---|---|
| `msrc` | Microsoft | 85 | `msrc.microsoft.com` `/update-guide/` `/cvrf/` `/csaf/`<br>`api.msrc.microsoft.com` | [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) | читается, 955 знаков; через официальный CSAF |
| `drupal` | Drupal | 4 | `drupal.org` `/sa-core-` `/sa-contrib-`<br>`www.drupal.org`, `classic.drupal.org` | [CVE-2026-154269](https://www.drupal.org/sa-core-2026-020) | читается, 2904 знаков |
| `vates` | Vates | 1 | `docs.vates.tech` `/` | [CVE-2026-133469](https://docs.vates.tech/security-advisories/advisories/2026/vates-sa-2026-062/) | читается, 4638 знаков |
| `cisco` | Cisco | 32 | `sec.cloudapps.cisco.com` `/security/center/` `/.well-known/csaf/`<br>`www.cisco.com` | [CVE-2026-131524](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV) | читается, 7503 знаков; через официальный CSAF |
| `fortinet` | Fortinet | 19 | `www.fortiguard.com` `/psirt/FG-IR-`<br>`fortiguard.fortinet.com` | [CVE-2026-142383](https://www.fortiguard.com/psirt/FG-IR-26-280) | читается, 1040 знаков, строк версий 4 |
| `pan` | Palo Alto Networks | 7 | `security.paloaltonetworks.com` `/` | [CVE-2026-0342](https://security.paloaltonetworks.com/CVE-2026-0342) | читается, 11731 знаков |
| `broadcom` | Broadcom | 11 | `support.broadcom.com` `/web/ecx/support-content-notification/` `/external/article/`<br>`knowledge.broadcom.com` | [CVE-2026-123903](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39626) | читается, 6138 знаков |
| `citrix` | Citrix | 11 | `support.citrix.com` `/s/article/` `/external/article/` | [CVE-2024-8068](https://support.citrix.com/external/article/691941/citrix-session-recording-security-bullet.html) | читается, 627 знаков |
| `apple` | Apple | 22 | `support.apple.com` `/en-us/` | [CVE-2026-145459](https://support.apple.com/en-us/150281) | читается, 820 знаков |
| `google-android` | Google | 22 | `source.android.com` `/docs/security/bulletin/` | [CVE-2026-58704](https://source.android.com/docs/security/bulletin/pixel/2026/2026-09-01) | читается, 859 знаков |
| `mozilla` | Mozilla | 1 | `www.mozilla.org` `/en-US/security/advisories/` | [CVE-2024-9680](https://www.mozilla.org/en-US/security/advisories/mfsa2024-51/) | читается, 554 знаков |
| `atlassian` | Atlassian | 1 | `www.atlassian.com` `/trust/security/advisories` `/security/`<br>`confluence.atlassian.com` | [CVE-2023-22527](https://confluence.atlassian.com/security/cve-2023-22527-rce-remote-code-execution-vulnerability-in-confluence-data-center-and-confluence-server-1333990257.html) | читается, 1427 знаков |
| `mitel` | Mitel | 16 | `www.mitel.com` `/support/security-advisories/` | [CVE-2026-146888](https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015) | читается, 1855 знаков, строк версий 1 |
| `barracuda` | Barracuda Networks | 3 | `trust.barracuda.com` `/security/` | [CVE-2026-151754](https://trust.barracuda.com/security/cve-2026-151754) | читается, 3834 знаков, строк версий 4 |
| `ivanti` | Ivanti | 15 | `forums.ivanti.com` `/s/article/` | [CVE-2025-4428](https://forums.ivanti.com/s/article/Security-Advisory-Ivanti-Endpoint-Manager-Mobile-EPMM) | страница собирается JavaScript, текста нет |
| `google-chrome` | Google | 18 | `chromereleases.googleblog.com` `/` | [CVE-2026-87491](https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0808145027.html) | номер CVE есть только в шаблоне скрипта |
| `google-cloud` | Google | 18 | `cloud.google.com` `/support/bulletins` | [CVE-2024-21626](https://cloud.google.com/support/bulletins) | в образце KEV нет своего бюллетеня |
| `ping` | Ping Identity | 1 | `support.pingidentity.com` `/s/article/` | [CVE-2026-133146](https://support.pingidentity.com/s/article/SECADV202609-Privilege-Escalation-through-Self-Service-Registration-in-PingAM-and-ForgeOps-Platform-deployments) | страница собирается JavaScript, текста нет |
| `acronis` | Acronis | 4 | `security-advisory.acronis.com` `/advisories/` | [CVE-2026-87887](https://security-advisory.acronis.com/advisories/SEC-12645) | страница собирается JavaScript, текста нет |

Изменения в старых записях:

- `msrc`: страница MSRC собирается JavaScript, поэтому вместо неё читается официальный CSAF с `api.msrc.microsoft.com`.
- `cisco`: robots страницы бюллетеня уводит на вход, поэтому читается официальный CSAF с `www.cisco.com/.well-known/csaf/`.
- `fortinet`: добавлен второй официальный host `fortiguard.fortinet.com`, путь сужен до `/psirt/FG-IR-`.

Остальные 14 записей (CISA, CERT, исследователи) не менялись.

## Добавлены 29.12.2026 по решению владельца (9 новых записей и путь у `apache-httpd`)

Проверено на настоящих бюллетенях тем же кодом. Версии сверены со страницей.

| id | Вендор | KEV за 90 дней | Адрес | Пример бюллетеня | Результат |
|---|---|---:|---|---|---|
| `php-src` | PHP | 2 | `github.com` `/php/php-src/security/advisories/` | [CVE-2026-109618](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w) | читается, строк версий 4: 8.2.35, 8.3.36, 8.4.27, 8.5.12 |
| `zammad` | Zammad | 2 | `zammad.com` `/en/advisories/` | [CVE-2026-102489](https://zammad.com/en/advisories/cve-2026-102489-cve-2026-102490) | читается: 6.5 и старше, 7.0 и новее не затронуты |
| `zammad-github` | Zammad | 1 | `github.com` `/zammad/zammad/security/advisories/` | [CVE-2026-102490](https://github.com/zammad/zammad/security/advisories/GHSA-p97w-927q-8vxq) | читается: до 7.2.1, исправлено в 7.2.2 |
| `movabletype` | Six Apart | 3 | `movabletype.org` `/news/` | [CVE-2026-139968](https://movabletype.org/news/2026/12/mt-933-released.html) | читается: 9.3.3, 9.0.13, 8.8.9 |
| `unrealircd` | UnrealIRCd | 1 | `www.unrealircd.org` `/index/news` | [CVE-2026-114713](https://www.unrealircd.org/index/news) | читается: 6.2.7.1; на странице есть и старые новости |
| `apache-struts` | Apache | 1 | `struts.apache.org` `/announce-` `/docs/` | [CVE-2024-53677](https://struts.apache.org/announce-2024) | объявления читаются: 6.4.0; `/docs/s2-*.html` переадресует на cwiki.apache.org, туда не идём |
| `apache-tomcat` | Apache | 1 | `tomcat.apache.org` `/security-` | [CVE-2023-45648](https://tomcat.apache.org/security-9.html) | не читается: проверка на ключи останавливается на словах «bearer token» в тексте страницы |
| `strapi` | Strapi | 1 | `strapi.io` `/blog/security-` | [CVE-2023-22894](https://strapi.io/blog/security-disclosure-of-vulnerabilities-cve) | не читается: отклоняет проверка prompt injection |
| `monai-label` | Project MONAI | 1 | `github.com` `/Project-MONAI/MONAILabel/security/advisories/` | [CVE-2026-133968](https://github.com/Project-MONAI/MONAILabel/security/advisories/GHSA-qc22-rmgc-vg94) | не читается: на странице не назван номер CVE |

`apache-httpd`: открыт путь `/security/json/`. Это те же записи, что Apache подаёт в CVE Program, а их плагин уже читает; страница `vulnerabilities_24.html` читается как раньше. `atlassian`: `confluence.atlassian.com` `/security/` был одобрен раньше и читается (CVE-2023-22527), новой записи не нужно.

Не включены по решению владельца: forums.plex.tv, community.rocketsoftware.com, www.eg-secure.co.jp.

## Не внесены

| Вендор | KEV за 24 мес. | Что проверено | Почему не внесён |
|---|---:|---|---|
| Linux | 17 | git.kernel.org | robots запрещает; отдельных бюллетеней нет |
| SonicWall | 10 | psirt.global.sonicwall.com | текст появляется только через JavaScript |
| D-Link | 6 | supportannouncement.us.dlink.com | адрес с параметрами запроса; часть страниц без номера CVE |
| SAP | 5 | support.sap.com, me.sap.com | robots запрещает; заметки только после входа |
| F5 | 5 | my.f5.com | текст появляется только через JavaScript |
| ServiceNow | 1 | support.servicenow.com | текст появляется только через JavaScript |
| Claris | 1 | support.claris.com | текст появляется только через JavaScript |
| Plex | 4 | forums.plex.tv | форум, номер CVE не назван |
| JFrog | 4 | docs.jfrog.com | только список ссылок; страница выпусков переадресует |
| Qualcomm | 4 | docs.qualcomm.com | текст появляется только через JavaScript |
| Gladinet | 4 | centrestack.com, triofox.com | текста нет или ответ 403 |
| TP-Link | 4 | www.tp-link.com | номер CVE не назван |
| Danfoss | 3 | www.danfoss.com | ответ 403 |
| BeyondTrust | 3 | www.beyondtrust.com | ответ 403 |
| TrueConf | 3 | trueconf.com | страница 404; остальное у сторонней CERT |
| Ubiquiti | 3 | community.ui.com | текст появляется только через JavaScript |
| Kentico | 3 | devnet.kentico.com | страница больше лимита |
| Roundcube | 3 | roundcube.net, GitHub releases | номер CVE не назван |
| SmarterTools | 3 | www.smartertools.com | номер CVE не назван |
| ASUS | 3 | www.asus.com | страницы поддержки моделей, а не бюллетени |
| Sitecore | 3 | support.sitecore.com | текст появляется только через JavaScript |
| ONLYOFFICE | 2 | www.onlyoffice.com | номер CVE не назван |
| HPE / Juniper | 2 | support.hpe.com, supportportal.juniper.net | текст появляется только через JavaScript |
| Progress | 2 | community.progress.com | текст появляется только через JavaScript |
| WatchGuard | 2 | www.watchguard.com | бюллетени переехали, старый адрес переадресует |
| Commvault | 2 | documentation.commvault.com | robots запрещает |
| CrushFTP | 2 | www.crushftp.com | вики с адресом через параметр запроса |
| Rockwell | 1 | support.rockwellautomation.com | robots запрещает |
| WSO2 | 1 | security.docs.wso2.com | robots недоступен |
| Apache Struts и другие | - | lists.apache.org | текст появляется только через JavaScript |
| Quantum (второй адрес) | - | www.squarebox.com | robots недоступен |

## На что обратить внимание

Путь этих адресов шире, чем у страниц «один бюллетень, один адрес», потому что вендор публикует бюллетени в общем разделе: `wordpress` (`/news/`), `n-able` (страница статуса по годам), `checkpoint-psirt` и `jetbrains-teamcity` (блоги), `netscaler` (блог), `veeam` (`/kb`), `ibm` (`/support/pages/node/`). Страница всё равно принимается, только если в ней назван этот CVE и этот продукт.

GitHub: только `/<организация>/<репозиторий>/security/advisories/`.
