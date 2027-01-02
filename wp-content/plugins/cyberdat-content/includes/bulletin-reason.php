<?php
/**
 * Why the bulletin of the vendor did not come, in the words of the owner. The collector leaves one line for every address it asked
 * (journal of the import, code BULLETIN_SOURCES); the queue shows it beside the mark, with the link. Nothing here fetches or decides.
 */
defined('ABSPATH') || exit;
/** One line of the journal: ['url','result'=>'READ'|code,'http'?,'detail'?]. */
function cdca_bulletin_reason(array $line): string {
 $http=(int)($line['http']??0);$code=(string)($line['detail']??'');if($code===''){$code=(string)($line['result']??'');}
 if($http===404||$http===410){return "По этому адресу страницы нет (ответ сайта $http).";}
 if($http===429){return 'Сайт ограничил число запросов (ответ 429).';}
 if($http>=500){return "Сайт производителя не работал (ответ $http).";}
 if($http>=400){return "Сайт производителя не отдаёт страницу программе (ответ $http).";}
 return match($code){
  'NOT_LISTED'=>'Этого сайта нет в списке разрешённых источников.',
  'CONDITION_NOT_MET'=>'Такую страницу программа берёт, только если номер CVE выдала сама эта организация, а ссылка и продукт стоят в записи CVE. Здесь это не так.',
  'NO_LINK'=>'В записи CVE и в каталоге CISA нет ссылки на бюллетень производителя.',
  'NOT_RECORDED'=>'Материал собран раньше, чем программа начала записывать причину.',
  'NOT_ASKED'=>'Программа не дошла до этого адреса: лимит запросов на одну тему закончился.',
  'ROBOTS_DENIED'=>'Сайт запрещает программам читать эту страницу (robots.txt).',
  'ROBOTS_UNREACHABLE','ROBOTS_INVALID_CRAWL_DELAY'=>'Правила сайта для программ (robots.txt) не прочитались, поэтому страница не запрашивалась.',
  'ROBOTS_CRAWL_DELAY_EXCEEDS_BUDGET','ENRICHMENT_BUDGET_EXCEEDED','SOURCE_TRUNCATED'=>'Лимит времени и запросов на одну тему закончился.',
  'link_only','PAGE_WITHOUT_TEXT'=>'Сайт отдаёт пустую страницу, текст появляется только в браузере.',
  'PAGE_BEHIND_LOGIN'=>'Страница открывается только после входа.',
  'PAGE_WITHOUT_CVE'=>'Страница получена, но этого номера CVE на ней нет.',
  'PAGE_WITHOUT_PRODUCT'=>'Страница получена, но продукт на ней назван иначе, чем в каталоге CISA.',
  'REDIRECT_HOST_CHANGED','REDIRECT_SCOPE_DENIED'=>'Адрес ведёт на другой сайт, а его нет в списке разрешённых.',
  'REQUEST_TIMEOUT'=>'Сайт не ответил вовремя.','DNS_ERROR'=>'Адрес сайта не нашёлся.','HTTP_ERROR'=>'Соединиться с сайтом не удалось.',
  'RESPONSE_TOO_LARGE'=>'Страница слишком большая.','RESPONSE_NOT_TEXT','RESPONSE_ARCHIVE_DENIED'=>'Бюллетень выложен файлом, который программа не читает.',
  default=>'Страница получена, но текст бюллетеня из неё не выделился.'};
}
/**
 * [[address, reason]] for the box above the draft: what was asked at the vendor for this material, at most three. When nothing was asked,
 * the first link of the material that is no catalog and no code: its site is not approved, or the material is older than the journal.
 */
function cdca_bulletin_missing(array $snapshot,?array $journal): array {
 $out=[];$asked=[];$plain=static fn(string $u)=>rtrim(strtok($u,'?#')?:$u,'/');
 foreach($journal??[] as $line){if(!is_array($line)||!is_string($line['url']??null)){continue;}$asked[$plain($line['from']??$line['url'])]=true;$asked[$plain($line['url'])]=true;if(($line['result']??'')!=='READ'&&($line['role']??'vendor_advisory')==='vendor_advisory'){$out[]=[(string)($line['from']??$line['url']),cdca_bulletin_reason($line)];}}
 if($out){$seen=[];foreach($out as [$u,$why]){$seen[$u]??=[$u,$why];}return array_slice(array_values($seen),0,3);}
 require_once __DIR__.'/c2/story.php';require_once __DIR__.'/c2/editorial-data.php';$links=[];foreach($snapshot['reference_links']??[] as $r){$u=cdca_source_page($r['url']??'');if(is_string($u)&&str_starts_with($u,'https://')){$links[$plain($u)]=$u;}}
 foreach($links as $key=>$u){if(isset($asked[$key])||preg_match('~^(?:git\.|(?:.*\.)?(?:cisa\.gov|nist\.gov|cve\.org|githubusercontent\.com)$)~D',(string)parse_url($u,PHP_URL_HOST))||preg_match('~/(?:commit|commits|c|pull|merge_requests|compare|blob|tree)/~',(string)parse_url($u,PHP_URL_PATH))){continue;}
  $listed=null;try{$listed=CDCA_C2_Story_HTTP::matchEntry($u,array_column(CDCA_C2_Story::data('source-domains')['entries'],'id'));}catch(Exception $e){/* not one of the reviewed sites */}
  if(isset($listed['condition'])){continue;}if($listed===null||$listed['role']==='vendor_advisory'){return [[$u,cdca_bulletin_reason(['result'=>$listed===null?'NOT_LISTED':($journal===null?'NOT_RECORDED':'NOT_ASKED')])]];}}
 return [['',cdca_bulletin_reason(['result'=>'NO_LINK'])]];
}
/** The journal of one job: what its last collection asked; null when the material is older than the journal. */
function cdca_bulletin_journal($store,array $job): ?array {
 $t=$store->p.'c2_import_audit';$item=(int)($job['research_item']??0);if($item<1||$store->db->get_var($store->db->prepare('SHOW TABLES LIKE %s',$store->db->esc_like($t)))!==$t){return null;}
 $row=$store->db->get_var($store->db->prepare("SELECT detail FROM {$t} WHERE research_item=%d AND source_hash=%s AND code='BULLETIN_SOURCES' ORDER BY id DESC LIMIT 1",$item,(string)($job['source_hash']??'')));$d=is_string($row)?json_decode($row,true):null;return is_array($d['sources']??null)?$d['sources']:null;
}
