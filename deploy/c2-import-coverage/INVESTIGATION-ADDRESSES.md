# Addresses of the investigation publishers

Written by `egress_patch.py list` from `investigation-policy.json`. The patched gate opens exactly these: GET over HTTPS,
the feed or sitemap at its full path, articles below their path, and `/robots.txt` of the same host.

| Publisher | Host | Feed or sitemap | Articles |
|---|---|---|---|
| Microsoft | www.microsoft.com | `/en-us/security/blog/feed/` | `/en-us/security/blog/` |
| Cisco Talos | blog.talosintelligence.com | `/rss/` | `/` |
| Unit 42 | unit42.paloaltonetworks.com | `/feed/` | `/` |
| Google Threat Intelligence | feeds.feedburner.com, cloud.google.com | `/threatintelligence/pvexyqv7v0v` | `/blog/topics/threat-intelligence/` |
| CrowdStrike | www.crowdstrike.com | `/en-us/blog/feed` | `/en-us/blog/` |
| AWS Security | aws.amazon.com | `/blogs/security/feed/` | `/blogs/security/` |
| ESET | www.eset.com | `/blog/en/rss/feed/` | `/blog/en/research/` |
| SentinelOne Labs | www.sentinelone.com | `/labs/feed/` | `/labs/` |
| Elastic Security Labs | www.elastic.co | `/security-labs/rss/feed.xml` | `/security-labs/` |
| Check Point Research | research.checkpoint.com | `/feed/` | `/` |
| Zscaler ThreatLabz | www.zscaler.com | `/blogs/feeds/security-research` | `/blogs/security-research/` |
| Rapid7 | www.rapid7.com | `/rss.xml` | `/blog/post/` |
| Cloudflare | blog.cloudflare.com | `/tag/security/rss/` | `/` |
| Bitdefender Labs | www.bitdefender.com | `/nuxt/api/en-us/rss/labs/` | `/en-us/blog/labs/` |
| Symantec | www.security.com | `/rss/v1/blogs/rss.xml/221` | `/threat-intelligence/` |
| IBM X-Force | www.ibm.com | `/us-en.sitemap.xml` | `/think/x-force/` |
| Netskope Threat Labs | www.netskope.com | `/feed` | `/blog/` |
| Huntress | www.huntress.com | `/blog/rss.xml` | `/blog/` |
| Volexity | www.volexity.com | `/feed/` | `/blog/` |
| Recorded Future | www.recordedfuture.com | `/feed` | `/research/` |
| Wiz | www.wiz.io | `/feed/rss.xml` | `/blog/` |
| Group-IB | www.group-ib.com | `/blog_post-sitemap.xml` | `/blog/` |
| Arctic Wolf Labs | arcticwolf.com | `/resources/category/blog/feed/` | `/resources/blog/` |
| Sekoia | www.sekoia.com | `/blog/rss.xml` | `/blog/` |
| Datadog Security Labs | securitylabs.datadoghq.com | `/rss/feed.xml` | `/articles/` |

26 hosts:

```text
arcticwolf.com
aws.amazon.com
blog.cloudflare.com
blog.talosintelligence.com
cloud.google.com
feeds.feedburner.com
research.checkpoint.com
securitylabs.datadoghq.com
unit42.paloaltonetworks.com
www.bitdefender.com
www.crowdstrike.com
www.elastic.co
www.eset.com
www.group-ib.com
www.huntress.com
www.ibm.com
www.microsoft.com
www.netskope.com
www.rapid7.com
www.recordedfuture.com
www.security.com
www.sekoia.com
www.sentinelone.com
www.volexity.com
www.wiz.io
www.zscaler.com
```
