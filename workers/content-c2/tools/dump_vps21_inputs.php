<?php
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');define('CDCA_C2_ISOLATED_TEST',true);
// Offline dump of the VPS vps-21 (78a5f08) parser->scope->ledger->Input::build path for the three saved fixtures. No DB, no freeze, no claim, no network.
// Produces e2e/fixtures/vps21-78a5f08-inputs.json (bulletin sources, scope, ledger as the VPS builds them).
// Run in the pinned offline PHP image with an LF `git archive` of feat/content-agent-c2-vps-21 @ 78a5f08 (plus its composer
// vendor dir) mounted read-only at /r and a node binary for the PID step (CDCA_C2_TEST_NODE):
//   docker run --rm --network none -e CDCA_C2_TEST_NODE=/nodebin/node -v <node dir>:/nodebin:ro -v <archive>:/r:ro \
//     -v <e2e/fixtures>:/k:ro -v <out dir>:/out -w /out <php image id> php /out/dump_vps21_inputs.php
// The CISA KEV records are the verbatim catalog entries of e2e/fixtures/cisa-kev-targets.json (mount e2e/fixtures at /k:ro);
// the VPS test's synthetic KEV template (one dateAdded and one description for all three targets) is not used.
// The lease secret below is an all-zero test value of the isolated fixture config, not a credential.
$T='/r/tests';$p='/r/wp-content/plugins/cyberdat-content';
require $p.'/includes/contracts.php';require $p.'/includes/evidence.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','enrichment','input'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
require $T.'/lib/content-c2-bulletin-freeze-fixture.php';
$now=strtotime('2026-12-07T17:00:00Z');$cycle=json_decode(file_get_contents('/r/schemas/content-agent-c2/examples.cycle.json'),true);
$config=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'fixture','lease_secret'=>str_repeat('0',64),'models'=>$cycle['claim_response']['job']['input']['generation']['allowed_models']]);$schema=new CDCA_C2_Schema();$facts=new CDCA_C2_Facts($schema->caps());$checks=[];$dump=[];
function bfCheck(string $id,bool $ok): void {global $checks;$checks[$id]=$ok;if(!$ok){throw new RuntimeException('FAIL '.$id);}}
class BF_HTTP extends CDCA_C2_Vendor_HTTP {
 public int $calls=0;
 public function __construct(private ?string $url,private ?string $body){parent::__construct();}
 public function fetch(string $url): array {++$this->calls;if($url!==$this->url||$this->body===null){throw new RuntimeException('No source/HTTP allowed in this fixture');}return ['url'=>$url,'http'=>200,'headers'=>['content-type'=>'text/html'],'body'=>$this->body];}
}
$fixtures=$T.'/fixtures/content-c2-bulletins';$targets=[
 'drupal'=>['cve'=>'CVE-2026-136716','product'=>'Core','vendor'=>'Drupal'],
 'vates'=>['cve'=>'CVE-2026-133469','product'=>'Xen Orchestra','vendor'=>'Vates'],
 'msrc-rss'=>['cve'=>'CVE-2026-139934','product'=>'Azure API Management','vendor'=>'Microsoft']
];$manifest=json_decode(file_get_contents($fixtures.'/manifest.json'),true);$kevEntries=json_decode(file_get_contents('/k/cisa-kev-targets.json'),true)['entries'];$rawDir=getenv('CDCA_C2_SAVED_VENDOR_HTML');$id=0;
foreach($targets as $name=>$target){++$id;$cve=$target['cve'];$display=$name==='drupal'?'Drupal Core':($name==='vates'?'Vates Xen Orchestra':'Microsoft Azure API Management');$url=$name==='drupal'?'https://www.drupal.org/sa-core-2026-019':($name==='vates'?'https://docs.vates.tech/security-advisories/advisories/2026/vates-sa-2026-062/':'https://msrc.microsoft.com/update-guide/vulnerability/'.$cve);$body=$name==='msrc-rss'?null:file_get_contents($rawDir?$rawDir.'/'.$name.'.raw.html':$fixtures.'/'.$name.'.html');
 if($body!==null){bfCheck($name.'/saved-html-hash',hash('sha256',$body)===$manifest[$name][$rawDir?'original_raw_sha256':'fixture_sha256']);}
 $kev=$kevEntries[$name];bfCheck($name.'/kev-cve',$kev['cveID']===$cve);
 $source=['id'=>'S1','research_item_id'=>100+$id,'source_id'=>$cve,'source'=>'kev','title'=>$kev['vulnerabilityName'],'url'=>'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='.$cve,'publisher'=>'CISA KEV','published'=>$kev['dateAdded'].'T00:00:00Z','source_updated'=>null,'content_hash'=>hash('sha256',json_encode($kev)),'cves'=>[$cve],'active'=>true,'kev_confirmed'=>true,'content'=>['level'=>'summary','content_truncated'=>false],'references'=>[$url],'notes_links'=>[]];
 $summary=$kev['shortDescription'];
 $fragments=[['source_id'=>'S1','text'=>$kev['vulnerabilityName'],'evidence_type'=>'official_excerpt','locator'=>'research.payload.cisa_original.vulnerabilityName','verification_status'=>'source_reported'],['source_id'=>'S1','text'=>$summary,'evidence_type'=>'official_excerpt','locator'=>'research.payload.cisa_original.shortDescription','verification_status'=>'source_reported'],['source_id'=>'S1','text'=>'Added to the Known Exploited Vulnerabilities catalog on '.$kev['dateAdded'].'.','evidence_type'=>'official_excerpt','locator'=>'research.payload.cisa_original.dateAdded#template=cisa-kev-catalog-added/1','verification_status'=>'source_reported'],['source_id'=>'S1','text'=>json_encode(['cves'=>[$cve]]),'evidence_type'=>'cve_metadata','locator'=>'research.payload.cve_ids/assessment','verification_status'=>'source_reported']];$source['summary']=$summary;$sources=[$source];
 if($name==='msrc-rss'){$rss=['id'=>'S2','research_item_id'=>47034,'source_id'=>$cve,'source'=>'msrc','cves'=>[$cve],'url'=>$url,'publisher'=>'Microsoft Security Response Center','published'=>'2026-12-03T16:00:00Z','source_updated'=>null,'title'=>'CVE-2026-139934 Azure API Management Elevation of Privilege Vulnerability','summary'=>'Incorrect authorization in Azure API Management allows an unauthorized attacker to elevate privileges over a network.','content_hash'=>hash('sha256','stored-public-msrc-summary'),'content'=>['level'=>'summary','content_truncated'=>null,'extraction_method'=>'research_feed_projection'],'references'=>[$url]];$sources[]=$rss;$fragments[]=['source_id'=>'S2','text'=>$rss['summary'],'evidence_type'=>'source_claim','locator'=>'research.payload.summary','verification_status'=>'unverified'];}
 $e=['subject'=>$cve,'research_item'=>100+$id,'topic_id'=>hash('sha256','synthetic-'.$name),'source_hash'=>hash('sha256','source-'.$name),'sources'=>$sources,'fragments'=>$fragments,'cves'=>[$cve]];$legacy=cdca_brief($e,'news',false);bfCheck($name.'/initial-gate',$legacy['sufficiency']['generation_allowed']);$http=new BF_HTTP($name==='msrc-rss'?null:$url,$body);$artifact=CDCA_C2_Enrichment::collect($id,$legacy,$target,$config,$http);if($artifact['payload']['errors']){fwrite(STDERR,json_encode($artifact['payload']['errors'])."
");}bfCheck($name.'/source-admitted',!$artifact['payload']['errors']&&count($artifact['payload']['sources'])===1);
 $sourceOut=$artifact['payload']['sources'][0];if($name!=='msrc-rss'){bfCheck($name.'/original-extracted-text',hash_equals($manifest[$name]['expected_extracted_text_sha256'],$sourceOut['vendor_bulletin']['text_sha256']));bfCheck($name.'/wire-revision',$sourceOut['vendor_bulletin']['extractor_revision']==='c2-vendor-text/1');bfCheck($name.'/private-source-policy',$sourceOut['extraction']['policy']==='c2-source-text/1');}
 else{bfCheck($name.'/zero-fetch',$http->calls===0);bfCheck($name.'/not-complete-bulletin',!isset($sourceOut['vendor_bulletin'])&&$sourceOut['audit']['complete_bulletin']===false);}
 $attached=CDCA_C2_Enrichment::attach($legacy,$artifact,$id,$config);$prepared=c2BulletinFixtureReview($attached,$target);$format=$name==='msrc-rss'?'news_brief':'news_explained';bfCheck($name.'/automatic-format',$prepared['sufficiency']['allowed_format']===$format);
 $job=['id'=>$id,'is_test'=>0,'status'=>'queued','revision'=>2];$input=CDCA_C2_Input::build($job,$prepared,$config,$schema,$facts,'00000000-0000-4000-8000-'.str_pad((string)$id,12,'0',STR_PAD_LEFT),$now,$prepared['c2_scope']['annotations']);(new CDCA_C2_Snapshot($schema,$facts))->validate(json_decode(CDCA_C2_JSON::canonical($input))->evidence_snapshot);$dump[$name]=json_decode(CDCA_C2_JSON::canonical($input),true);
}
file_put_contents('/out/vps21-inputs.json',json_encode($dump,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT));echo json_encode($checks),"
";
