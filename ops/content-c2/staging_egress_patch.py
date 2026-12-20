"""Narrow patch for the existing C2-only MU gate. All unrelated safety bytes stay unchanged."""
OLD_COMMAND="&& WP_CLI::get_runner()->arguments === ['cyberdat-content', 'c2', 'enrich']"
NEW_COMMAND="""&& in_array(WP_CLI::get_runner()->arguments, [
            ['cyberdat-content', 'c2', 'enrich'],
            ['cyberdat-content', 'c2', 'auto', 'tick'],
            ['cyberdat-content', 'c2', 'auto', 'assess'],
        ], true)"""
OLD_HOSTS="&& in_array($host, ['msrc.microsoft.com', 'api.msrc.microsoft.com', 'drupal.org', 'www.drupal.org', 'docs.vates.tech'], true)"
NEW_HOSTS="""&& in_array($host, ['msrc.microsoft.com', 'api.msrc.microsoft.com', 'drupal.org', 'www.drupal.org', 'docs.vates.tech',
            'www.mitel.com', 'trust.barracuda.com', 'support.pingidentity.com', 'security-advisory.acronis.com'], true)
        && !str_contains($path, '%') && !str_contains($path, '\\\\')
        && !preg_match('~/(?:\\.|\\.\\.)(?:/|$)~', $path)
        && ($path === '/robots.txt' || !isset([
                'www.mitel.com' => true, 'trust.barracuda.com' => true,
                'support.pingidentity.com' => true, 'security-advisory.acronis.com' => true,
            ][$host]) || (
                ($host === 'www.mitel.com' && str_starts_with($path, '/support/security-advisories/'))
                || ($host === 'trust.barracuda.com' && str_starts_with($path, '/security/'))
                || ($host === 'support.pingidentity.com' && str_starts_with($path, '/s/article/'))
                || ($host === 'security-advisory.acronis.com' && str_starts_with($path, '/advisories/'))
            ))"""
def patch(content):
 for old,new in [(OLD_COMMAND,NEW_COMMAND),(OLD_HOSTS,NEW_HOSTS)]:
  if content.count(old)!=1:raise ValueError('STAGING_SAFETY_BASE_DRIFT')
  content=content.replace(old,new,1)
 return content
