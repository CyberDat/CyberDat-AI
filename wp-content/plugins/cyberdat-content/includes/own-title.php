<?php
declare(strict_types=1);
if (!defined('ABSPATH')) { exit; }
/**
 * The title of a bulletin as its own page writes it: without the mark of a link to the heading ("Essentials¶") and without the
 * name of the site behind it ("… - Liferay Dev" on liferay.dev).
 */
function cdca_own_title(string $title,string $url=''): string {
 $title=trim(preg_replace('~\s*(?:[¶§🔗\x{FE0F}]\s*|(?<=\s)#\s*)+$~u','',trim(preg_replace('/\s+/u',' ',$title)))??$title);
 $bare=static fn(string $t)=>preg_replace('/[^\p{L}\p{N}]+/u','',mb_strtolower($t));$host=$bare(preg_replace('/^www\./','',(string)parse_url($url,PHP_URL_HOST)));
 if($host!==''&&preg_match('~^(.{8,}?)\s+[-–—|]\s+([^|]{2,40})$~u',$title,$m)&&$bare($m[2])!==''&&str_contains($host,$bare($m[2]))){$title=$m[1];}
 return $title;
}
/** A stored source. Older snapshots took the first heading of the page, which could be a section of its menu; then the line that names the product speaks for the bulletin. */
function cdca_source_title(array $source): string {
 $raw=trim(preg_replace('/\s*[—–:-]*\s*\(?approved product context\)?\s*[—–:-]*\s*/iu',' ',(string)($source['title']??$source['id']??'')));$title=cdca_own_title($raw,(string)($source['url']??''));
 if(($source['role']??'')==='vendor_advisory'&&($title===''||preg_match('~[¶§🔗]\s*$~u',$raw))){foreach($source['fragments']??[] as $f){
  if(!preg_match('~/(?:h[1-3](?:\[\d+\])?|title)(?:#|$)~',(string)($f['locator']??''))){continue;}$own=cdca_own_title(trim(preg_replace('/(?:\s+CVE-\d{4}-\d{4,}\s*)+$/i','',(string)$f['text'])));if($own!==''&&mb_strlen($own)<=200){return $own;}}}
 return $title!==''?$title:(string)($source['id']??'');
}
