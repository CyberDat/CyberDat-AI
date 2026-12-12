<?php
declare(strict_types=1);
define('ABSPATH','/isolated/');
$p=__DIR__.'/../wp-content/plugins/cyberdat-content/includes/';foreach(['c2/error','c2/json','c2/schema','c2/image','article-render'] as $m){require_once $p.$m.'.php';}
$checks=[];function check($id,$ok){global $checks;$checks[$id]=(bool)$ok;if(!$ok){throw new RuntimeException('FAIL '.$id);}}
function deny($id,$code,$fn){try{$fn();check($id,false);}catch(CDCA_C2_Error $e){check($id,$e->getMessage()===$code);}}
deny('unknown-profile-426','UNSUPPORTED_PROTOCOL',fn()=>CDCA_C2_Image::limit('c2-illustrations/99'));$schema=CDCA_C2_Schema::article31();$r=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/example.illustration-prepare.json'));
foreach([['c2-illustrations/1',1572864],['c2-illustrations/2',2097152]] as [$policy,$max]){$r->policy=$policy;foreach($r->variants as $v){$v->hero->bytes=$max;$v->social->bytes=$max;}$schema->validate('illustration-prepare.schema.json',$r);check($policy.'-boundary',true);$r->variants[0]->hero->bytes=$max+1;deny($policy.'-above-limit','INVALID_SCHEMA',fn()=>$schema->validate('illustration-prepare.schema.json',$r));}
// Deterministic noisy RGB fixture that genuinely requires more than 1.5 MiB after lossless encoding.
$im=imagecreatetruecolor(1600,900);$state=12345;for($y=0;$y<900;$y++){for($x=0;$x<1600;$x++){$state=($state*1103515245+12345)&0x7fffffff;$v=($state>>16)&255;$g=(($state>>24)&3)*85;imagesetpixel($im,$x,$y,($v<<16)|($g<<8));}}
ob_start();imagewebp($im,null,IMG_WEBP_LOSSLESS);$bytes=ob_get_clean();imagedestroy($im);
check('noisy-fixture-in-new-band',strlen($bytes)>1572864&&strlen($bytes)<=2097152);
$meta=(object)['mime'=>'image/webp','width'=>1600,'height'=>900,'bytes'=>strlen($bytes),'sha256'=>hash('sha256',$bytes)];
deny('legacy-rejects-large-lossless','IMAGE_SIZE',fn()=>CDCA_C2_Image::sanitize($bytes,$meta));$out=CDCA_C2_Image::sanitize($bytes,$meta,policy:'c2-illustrations/2');check('new-profile-real-lossless',$out['receipt']['metadata_removed']&&$out['receipt']['sanitized_bytes']<=2097152);
$a=imagecreatefromstring($bytes);$b=imagecreatefromstring($out['bytes']);$equal=true;for($y=0;$y<900;$y+=17){for($x=0;$x<1600;$x+=19){$equal=$equal&&imagecolorat($a,$x,$y)===imagecolorat($b,$x,$y);}}check('pixels-preserved',$equal);imagedestroy($a);imagedestroy($b);
$doc=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/example.explained.json'),true)['document'];$doc['key_facts']['cve']='CVE-2026-123456';$snapshot=[];$before=$doc;
$doc['related_cve']=['CVE-2026-123456'];check('primary-only-row-hidden',!str_contains(cdca_article_render($doc,$snapshot),'Related CVE'));
$doc['related_cve']=['CVE-2026-123456','CVE-2026-99999'];$html=cdca_article_render($doc,$snapshot);check('other-related-shown',str_contains($html,'Related CVE</dt><dd>CVE-2026-99999</dd>'));check('primary-filter-display-only',$doc['related_cve'][0]==='CVE-2026-123456');
$doc['related_cve']=['<script>bad()</script>'];$html=cdca_article_render($doc,$snapshot);check('hostile-related-not-rendered',!str_contains($html,'Related CVE')&&!str_contains($html,'<script>'));
echo json_encode(['status'=>'PASS','pass'=>count($checks),'total'=>count($checks),'fixture_bytes'=>strlen($bytes),'output_bytes'=>strlen($out['bytes']),'checks'=>$checks],JSON_PRETTY_PRINT),"\n";
