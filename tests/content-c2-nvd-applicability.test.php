<?php
declare(strict_types=1);define('ABSPATH','/isolated-nvd-applicability/');require __DIR__.'/../wp-content/plugins/cyberdat-research/includes/nvd-applicability.php';
function check($id,$yes){if(!$yes){throw new RuntimeException($id);}}
$c=(object)['id'=>'CVE-2026-10001','lastModified'=>'2026-12-19T10:00:00Z'];check('absent-does-not-change-old-projection',cdra_nvd_applicability($c)===null);
$c->configurations=json_decode('[{"nodes":[{"operator":"AND","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:example:app:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0"},{"vulnerable":false,"criteria":"cpe:2.3:o:example:platform:*:*:*:*:*:*:*:*"}]}]}]');
$r=cdra_nvd_applicability($c);check('complete-tree-preserved',json_encode($r['configurations'])===json_encode($c->configurations)&&$r['status']==='usable');check('part-hash',hash('sha256',json_encode($c->configurations,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES))===$r['configurations_sha256']);
$c->configurations[0]->nodes[0]->negate=true;$r=cdra_nvd_applicability($c);check('negation-preserved-not-invented',$r['configurations'][0]->nodes[0]->negate===true&&$r['status']==='usable');
$c->configurations=[];check('empty-is-unavailable',cdra_nvd_applicability($c)['status']==='unavailable');$c->configurations=new stdClass();check('object-is-not-list',cdra_nvd_applicability($c)['status']==='unusable');
$c->configurations=[(object)['cpeMatch'=>[(object)['vulnerable'=>'false','criteria'=>'cpe:2.3:a:example:app:*:*:*:*:*:*:*:*']]]];check('boolean-strict',cdra_nvd_applicability($c)['status']==='unusable');
$c->configurations=[(object)['cpeMatch'=>[(object)['vulnerable'=>true,'criteria'=>str_repeat('x',140000)]]]];$r=cdra_nvd_applicability($c);check('oversize-does-not-break-cve-ingestion',$r['status']==='unusable'&&$r['configurations']===null&&$r['reason']==='CPE_APPLICABILITY_TOO_LARGE');
echo json_encode(['status'=>'PASS','nvd_applicability_checks'=>8]),"\n";
