# Записи CVE Program: чьё это заявление

Дата: 24.12.2026. Файл: `schemas/content-agent-c2/identity/cna-owners.json`, правило `c2-cna-records/1`.

Запись `cves/<год>/<Nxxx>/CVE-….json` из `CVEProject/cvelistV5` считается заявлением производителя, только если `orgId` в её контейнере `cna` принадлежит производителю из KEV. Контейнеры `adp` (в том числе CISA) не читаются.

Проверка каждой строки: организация есть в официальном списке CNA, тот же `orgId` есть в списке источников NVD, и, где нашёлся пример, `orgId` стоит в реальной записи KEV. Пример «-» значит, что подходящей записи в KEV нет, но оба списка совпали.

Третьи стороны, в таблицу не входят: MITRE, VulnCheck, GitHub (`GitHub_M`), HackerOne, JPCERT, CISA ICS, Talos и другие. Если производитель поручил запись им, второго источника она не даёт. Так бывает у Mitel, Veeam, Quantum, Six Apart, Barracuda.

| Организация | Имена в записях | Вендор в KEV | Номер в списке CNA | Пример записи | Примечание |
|---|---|---|---|---|---|
| Acronis International GmbH | `Acronis` | Acronis | CNA-2021-0053 | CVE-2026-152070 | |
| Adobe Systems Incorporated | `adobe` | Adobe | CNA-2009-0001 | CVE-2025-54249 | |
| AMI | `AMI` | AMI | CNA-2023-0031 | CVE-2024-54085 | |
| Android (associated with Google Inc. or Open Handset Alliance) | `google_android` | Google, Android | CNA-2011-0002 | CVE-2025-48595 | |
| Apache Software Foundation | `apache` | Apache | CNA-2016-0004 | CVE-2024-38474 | |
| Apple Inc. | `apple` | Apple, Claris | CNA-2009-0002 | CVE-2026-145459 | Claris принадлежит Apple (claris.com) |
| Arista Networks, Inc. | `Arista` | Arista | CNA-2021-0008 | CVE-2026-114625 | |
| ASUSTeK Computer Incorporation | `ASUS` | ASUS | CNA-2024-0064 | CVE-2025-59374 | |
| Atlassian | `atlassian` | Atlassian | CNA-2017-0015 | CVE-2026-21589 | |
| BeyondTrust Inc. | `BT` | BeyondTrust | CNA-2024-0015 | CVE-2026-102764 | |
| Broadcom | `ca` | Broadcom, VMware | CNA-2017-0013 | - | |
| Check Point Software Ltd. | `checkpoint` | Check Point, checkpoint | CNA-2016-0008 | CVE-2026-93616 | |
| Chrome | `Chrome` | Google, Android | CNA-2011-0003 | CVE-2024-3157 | |
| Cisco Systems, Inc. | `cisco` | Cisco | CNA-2007-0001 | CVE-2026-131524 | |
| Citrix Systems, Inc. | `Citrix` | Citrix | CNA-2022-0003 | - | |
| Commvault Systems Inc. | `Commvault` | Commvault | CNA-2025-0044 | - | |
| ConnectWise LLC | `ConnectWise` | ConnectWise | CNA-2024-0036 | CVE-2026-84869 | |
| Danfoss | `Danfoss` | Danfoss | CNA-2025-0010 | CVE-2025-41450 | |
| Dassault Systèmes | `3DS`, `Dassault_Systemes` | Dassault Systèmes, 3ds | CNA-2022-0023 | CVE-2025-6204 | |
| Dell | `dell` | Dell | CNA-2011-0004 | CVE-2026-22769 | |
| Drupal.org | `drupal` | Drupal | CNA-2017-0002 | CVE-2026-154269 | |
| F5, Inc. | `F5`, `f5` | F5 | CNA-2016-0009 | CVE-2026-41225 | |
| Fortinet, Inc. | `fortinet` | Fortinet | CNA-2016-0010 | CVE-2026-142383 | |
| Fortra, LLC | `Fortra` | Fortra | CNA-2023-0082 | CVE-2025-10035 | |
| GeoVision Inc. | `GV` | GeoVision | CNA-2025-0043 | - | |
| Gitea Limited | `Gitea` | Gitea | CNA-2023-0039 | - | |
| GitLab Inc. | `GitLab` | GitLab | CNA-2020-0018 | CVE-2026-97229 | |
| Google LLC | `Google` | Google, Android | CNA-2020-0005 | CVE-2026-111497 | |
| Grafana Labs | `GRAFANA` | Grafana, Grafana Labs | CNA-2022-0048 | CVE-2025-4123 | |
| Hangzhou Hikvision Digital Technology Co., Ltd. | `hikvision` | Hikvision | CNA-2018-0002 | CVE-2021-36260 | |
| Hewlett Packard Enterprise (HPE) | `hpe` | Hewlett Packard Enterprise (HPE) | CNA-2016-0003 | CVE-2025-37164 | |
| Hitachi Vantara | `HITVAN`, `Hitachi_Vantara` | Hitachi Vantara | CNA-2022-0017 | CVE-2022-43769 | |
| IBM Corporation | `ibm` | IBM | CNA-2011-0007 | CVE-2026-123218 | |
| Internet Systems Consortium (ISC) | `isc` | ISC | CNA-2016-0020 | - | |
| Ivanti | `ivanti` | Ivanti | CNA-2024-0050 | CVE-2026-118527 | |
| Jenkins Project | `jenkins` | Jenkins | CNA-2018-0015 | CVE-2024-23897 | |
| JetBrains s.r.o. | `JetBrains` | JetBrains | CNA-2022-0004 | CVE-2026-136858 | |
| JFrog | `JFROG`, `JFrog` | JFrog | CNA-2021-0039 | CVE-2026-42016 | |
| Juniper Networks, Inc. | `juniper` | Juniper | CNA-2016-0001 | CVE-2025-21590 | |
| kernel.org | `Linux` | Linux | CNA-2024-0016 | CVE-2026-46300 | |
| Liferay, Inc. | `Liferay` | Liferay | CNA-2023-0016 | CVE-2025-4576 | |
| Marcelo Trylesinski | `Kludex` | Kludex | CNA-2026-0084 | - | |
| Meta Platforms, Inc. | `Meta` | Meta Platforms, whatsapp, Meta | CNA-2018-0001 | CVE-2026-23871 | |
| Microsoft Corporation | `microsoft` | Microsoft | CNA-2005-0005 | CVE-2026-145705 | |
| MongoDB, Inc. | `mongodb` | MongoDB | CNA-2018-0013 | CVE-2025-14847 | |
| Mozilla Corporation | `mozilla` | Mozilla | CNA-2012-0002 | CVE-2024-9680 | |
| N-able | `N-able` | N-able | CNA-2024-0030 | CVE-2026-86218 | |
| NetScaler | `NetScaler` | Citrix | CNA-2025-0061 | CVE-2026-88779 | отдельный CNA Citrix для NetScaler |
| Omnissa, LLC | `Omnissa` | Omnissa | CNA-2024-0078 | - | |
| Oracle | `oracle` | Oracle | CNA-2008-0001 | CVE-2026-21962 | |
| Palo Alto Networks, Inc. | `palo_alto` | Palo Alto Networks, paloaltonetworks | CNA-2018-0005 | CVE-2026-0342 | |
| PaperCut Software Pty Ltd | `PaperCut` | PaperCut | CNA-2023-0066 | CVE-2026-82078 | |
| Perforce | `Perforce` | Perforce | CNA-2016-0023 | - | |
| PHP Group | `php` | PHP Group, PHP | CNA-2018-0014 | CVE-2026-109618 | |
| Ping Identity Corporation | `Ping Identity`, `PingIdentity` | Ping Identity, pingidentity | CNA-2021-0042 | CVE-2026-133146 | |
| Progress Software Corporation | `ProgressSoftware` | Progress | CNA-2023-0045 | CVE-2026-8037 | |
| PTC Inc. | `PTC` | PTC | CNA-2025-0003 | CVE-2026-12569 | |
| Qualcomm, Inc. | `qualcomm` | Qualcomm | CNA-2017-0007 | CVE-2026-21385 | |
| Red Hat, Inc. | `redhat` | Red Hat, redhat | CNA-2005-0006 | CVE-2015-3246 | |
| Rockwell Automation | `Rockwell` | Rockwell | CNA-2022-0028 | - | |
| Samsung Mobile | `Samsung Mobile`, `SamsungMobile`, `Samsung_Mobile` | Samsung | CNA-2021-0001 | CVE-2025-21042 | |
| Samsung TV & Appliance | `samsung.tv_appliance` | Samsung | CNA-2023-0034 | CVE-2024-7399 | |
| SAP SE | `sap` | SAP | CNA-2017-0038 | CVE-2026-120017 | |
| ServiceNow | `SN` | ServiceNow | CNA-2023-0012 | CVE-2026-138442 | |
| Siemens | `siemens` | Siemens | CNA-2017-0006 | CVE-2026-110936 | |
| SolarWinds | `SolarWinds` | SolarWinds | CNA-2021-0027 | CVE-2026-28318 | |
| SonicWall, Inc. | `sonicwall` | SonicWall | CNA-2018-0004 | CVE-2026-83548 | |
| Sophos Limited | `Sophos` | Sophos | CNA-2021-0003 | CVE-2023-1671 | |
| Synology Inc. | `synology` | Synology | CNA-2017-0012 | CVE-2024-10441 | |
| TP-Link Systems Inc. | `TPLink` | TP-Link | CNA-2025-0017 | CVE-2025-9377 | |
| Trend Micro, Inc. | `trendmicro` | Trend Micro, trendmicro | CNA-2017-0017 | CVE-2026-34926 | |
| TYPO3 Association | `TYPO3` | TYPO3 | CNA-2025-0034 | CVE-2026-125160 | |
| Ubiquiti, Inc. | `Ubiquiti` | Ubiquiti | CNA-2026-0057 | - | |
| VMware by Broadcom | `vmware` | Broadcom, VMware | CNA-2016-0025 | CVE-2026-123903 | |
| WatchGuard Technologies, Inc. | `WatchGuard` | WatchGuard | CNA-2023-0013 | CVE-2025-14733 | |
| XWiki SAS | `XWiki` | XWiki | CNA-2026-0093 | - | |
| Zyxel Corporation | `Zyxel` | Zyxel | CNA-2021-0023 | CVE-2022-0342 | |

Всего 77. Paessler и Collabora есть в списке CNA, но их `orgId` подтвердить не удалось, поэтому они не внесены.
