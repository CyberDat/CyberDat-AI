<?php
/** c2-cna-records/1: whose statement a CVE record is, and which facts it gives. Synthetic records only; no network, no database. */
declare(strict_types=1);define('ABSPATH','/isolated-content-c2/');define('CDCA_C2_ISOLATED_TEST',true);
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';foreach(['contracts','evidence'] as $m){require $p.'/includes/'.$m.'.php';}
foreach(['error','json','unicode','schema','facts','story','enrichment','editorial-data','auto-plan'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
$n=0;function check(string $id,bool $ok):void {global $n;if(!$ok){fwrite(STDERR,'FAIL '.$id."\n");exit(1);}++$n;}
function code(callable $f):string {try{$f();return 'PASS';}catch(CDCA_C2_Error $e){return $e->getMessage();}}
$table=CDCA_C2_CNA::table();$registry=CDCA_C2_Story::data('source-domains')['entries'];$norm=[CDCA_C2_Identity_Policy::class,'norm'];

// The table: one owner per orgId, checked against two official lists, and the same organization as in the bulletin registry.
$ids=array_column($table['owners'],'org_id');check('one-row-per-cna',count($ids)===count(array_unique($ids))&&count($ids)>=70);
foreach($table['owners'] as $o){check('verified-'.$o['org_id'],preg_match('/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/D',$o['org_id'])===1&&preg_match('/^CNA-[0-9]{4}-[0-9]{4}$/D',$o['verified']['cna_list'])===1&&is_string($o['verified']['nvd_source'])&&$o['vendor_names']&&$o['short_names']);
 foreach($registry as $e){if($e['role']==='vendor_advisory'&&array_intersect(array_map($norm,$e['vendor_names']??[]),array_map($norm,$o['vendor_names']))){check('same-organization-as-the-bulletin-'.$e['id'],$e['independence_group']===$o['independence_group']);}}}
$third=['mitre'=>'8254265b-2729-46b6-b9e3-3dfca2d5bfca','VulnCheck'=>'83251b91-4cc7-4094-a5c7-464a1b83ea10','GitHub_M'=>'a0819718-46f1-4df5-94e2-005712e83aaa','hackerone'=>'36234546-b8fa-4601-9d6f-f4e334aa8ea1','icscert'=>'7d14cffa-0d7d-4270-9dc0-52cabd5a23a6'];
foreach($third as $k=>$id){check('third-party-is-no-owner-'.$k,!in_array($id,$ids,true));}
check('owner-only-for-its-own-vendor',CDCA_C2_CNA::owner('9dacffd4-cb11-413f-8451-fbbfd4ddc0ab','F5')!==null&&CDCA_C2_CNA::owner('9dacffd4-cb11-413f-8451-fbbfd4ddc0ab','Cisco')===null);
$url=CDCA_C2_CNA::url('CVE-2026-90001');check('address',$url==='https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/90xxx/CVE-2026-90001.json'&&CDCA_C2_CNA::cve($url)==='CVE-2026-90001'&&CDCA_C2_CNA::cve(str_replace('90xxx','91xxx',$url))===null&&CDCA_C2_CNA::cve(str_replace('CVEProject','other',$url))===null&&CDCA_C2_CNA::url('CVE-2026-0342')==='https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/0xxx/CVE-2026-0342.json');

$t=['cve'=>'CVE-2026-90001','vendor'=>'Adobe','product'=>'QuillSuite'];$adobe=null;foreach($table['owners'] as $o){if(in_array('Adobe',$o['vendor_names'],true)){$adobe=$o['org_id'];}}
$record=static fn(array $versions,array $more=[],array $affected=[])=>['dataType'=>'CVE_RECORD','cveMetadata'=>['cveId'=>'CVE-2026-90001','state'=>'PUBLISHED'],'containers'=>['cna'=>$more+['providerMetadata'=>['orgId'=>$adobe,'shortName'=>'adobe','dateUpdated'=>'2026-12-01T00:00:00.000Z'],'title'=>'Access issue','descriptions'=>[['lang'=>'en-US','value'=>"QuillSuite accepts a crafted request without a permission check.\n\nAn attacker can open the administration interface. (Internal severity: High)"]],'affected'=>[$affected+['vendor'=>'Adobe','product'=>'QuillSuite','defaultStatus'=>'unaffected','versions'=>$versions]],'problemTypes'=>[['descriptions'=>[['lang'=>'en','cweId'=>'CWE-862','description'=>'Missing Authorization']]]],'credits'=>[['value'=>'A Finder']]]]];
$get=static fn(array $d,?array $target=null)=>CDCA_C2_CNA::extract($d,'CVE-2026-90001',$target??$t);$rows=static fn(array $r)=>array_map(static fn($x)=>[$x['vulnerable'],$x['fixed']],$r['extraction']['affected_rows']);
$r=$get($record([['version'=>'1.0','lessThan'=>'1.4.2','status'=>'affected'],['version'=>'0','lessThan'=>'2.0.1','status'=>'affected']]));
check('rows',$rows($r)===[['1.0 before 1.4.2','1.4.2'],['before 2.0.1','2.0.1']]);check('rows-are-literal-evidence',!array_filter($r['extraction']['affected_rows'],static fn($x)=>!str_contains($r['text'],$x['line'])||!str_contains($x['line'],$x['fixed'])));
check('one-sentence-per-line',$r['parts'][1]['text']==="QuillSuite accepts a crafted request without a permission check.\nAn attacker can open the administration interface."&&$r['extraction']['description_locators']===['CVE:/containers/cna/descriptions/0/value']);
check('finders-are-not-taken',!str_contains(json_encode($r),'Finder'));check('weakness',in_array('CWE-862',array_column($r['parts'],'text'),true));check('identity-line',$r['parts'][0]['text']==='Adobe QuillSuite CVE-2026-90001'&&$r['cna_record']===['cve'=>'CVE-2026-90001','org_id'=>$adobe,'short_name'=>'adobe','date_updated'=>'2026-12-01T00:00:00.000Z']);
foreach($third as $k=>$id){$d=$record([]);$d['containers']['cna']['providerMetadata']['orgId']=$id;check('statement-of-a-third-party-refused-'.$k,code(static fn()=>$get($d))==='SOURCE_ORIGIN_INVALID');}
$d=$record([]);$d['containers']['cna']['providerMetadata']=['orgId'=>$third['mitre'],'shortName'=>'adobe'];check('a-short-name-alone-proves-nothing',code(static fn()=>$get($d))==='SOURCE_ORIGIN_INVALID');
check('record-of-another-vendor-refused',code(static fn()=>$get($record([]),['vendor'=>'Cisco']+$t))==='SOURCE_ORIGIN_INVALID');foreach(['REJECTED','RESERVED'] as $state){$d=$record([]);$d['cveMetadata']['state']=$state;check('state-'.$state,code(static fn()=>$get($d))==='EVIDENCE_INSUFFICIENT');}
$d=$record([]);$d['cveMetadata']['cveId']='CVE-2026-90002';check('record-of-another-cve-refused',code(static fn()=>$get($d))==='EVIDENCE_INSUFFICIENT');$d=$record([]);$d['containers']['adp']=[$d['containers']['cna']];unset($d['containers']['cna']);check('only-the-cna-container',code(static fn()=>$get($d))==='EVIDENCE_INSUFFICIENT');

// A fixed release is stated by the record or it is not a fact.
$none=static fn(array $v,array $more=[],array $affected=[])=>$rows($get($record($v,$more,$affected)))===[];$last=[['version'=>'1.0','lessThanOrEqual'=>'1.4.1','status'=>'affected']];
check('last-affected-alone-gives-no-fix',$none($last));check('wildcard-gives-no-fix',$none([['version'=>'1.0','lessThan'=>'*','status'=>'affected']])&&$none([['version'=>'1.0','lessThan'=>'2.*','status'=>'affected']]));
check('default-affected-gives-no-fix',$none([['version'=>'1.0','lessThan'=>'1.4.2','status'=>'affected']],[],['defaultStatus'=>'affected']));
check('solution-names-the-release',$rows($get($record($last,['solutions'=>[['lang'=>'en','value'=>'Upgrade to QuillSuite version 1.4.3 or above. Upgrade to QuillSuite version 2.0.9 or above.']]])))===[['1.0 through 1.4.1','1.4.3']]);
$say=static fn(string $s)=>['descriptions'=>[['lang'=>'en','value'=>$s]]];check('description-names-the-release',$rows($get($record($last,$say('QuillSuite has an access issue. Users are recommended to upgrade to version 1.4.2, which fixes this issue.'))))===[['1.0 through 1.4.1','1.4.2']]);
check('an-affected-range-in-the-text-is-no-fix',$none($last,$say('An access issue in QuillSuite 1.0 through 1.4.2 lets an attacker open the administration interface.')));check('a-prerelease-is-not-the-release',$none($last,$say('QuillSuite has an access issue. Users should upgrade to version 1.4.2-M1.'))&&$none([['version'=>'1.0','lessThan'=>'1.4.2-rc1','status'=>'affected']]));
check('the-table-is-complete-or-absent',$none([['version'=>'1.0','lessThan'=>'1.4.2','status'=>'affected'],['version'=>'2.0','lessThanOrEqual'=>'2.3.0','status'=>'affected']]));
$many=array_map(static fn($i)=>['version'=>"$i.0",'lessThan'=>"$i.1.2",'status'=>'affected'],range(1,41));$r=$get($record($many));check('a-long-table-stays-text',$r['extraction']['affected_rows']===[]&&str_contains($r['text'],'fixed in 41.1.2'));
$r=$get($record([['version'=>'1.0','lessThan'=>'1.4.2','status'=>'affected'],['version'=>'2.0','lessThan'=>'https://example.com/releases','status'=>'affected']]));check('an-address-is-no-release',$r['extraction']['affected_rows']===[]&&!str_contains($r['text'],'https://'));
check('angle-brackets-are-text',str_contains($get($record([],$say('A request with a <detail> element that holds an <exceptionName> starts the named class in QuillSuite.')))['parts'][1]['text'],'a <detail> element that holds an <exceptionName> starts'));
check('only-not-affected-releases-listed',$none([['version'=>'9.3.2','status'=>'unaffected']],[],['defaultStatus'=>'affected']));

// Linux, CVE-2026-52910: a crash report in the description is no text for a reader. The commit ids name the fix, not a release.
$splat="In the QuillSuite kernel, the following vulnerability has been resolved: free the filter after a grace period.\n\nThe report shows a use after free of the filter.\n\nBUG: KASAN: vmalloc-out-of-bounds in reuse_select+0x3a4/0x5e0 net/core/reuse.c:591\nRead of size 4 at addr ffffc9000051e004 by task slowme/10208\nCPU: 6 UID: 1000 PID: 10208 Comm: slowme Not tainted\nCall Trace:\n <TASK>\n dump_stack_lvl+0x76/0xa0 lib/dump_stack.c:122\n </TASK>\nRIP: 0010:0x7f1c2ab4\n\nFree the filter only when no reader is left.";
$r=$get($record([],$say($splat)));$all=json_encode($r);check('no-debug-output',!array_filter(['KASAN','ffffc900','Call Trace','<TASK>','RIP','dump_stack','PID'],static fn($x)=>str_contains($all,$x))&&str_contains($all,'Free the filter only when no reader is left.')&&str_contains($all,'The report shows a use after free of the filter.'));
foreach(['BUG: KASAN: slab-use-after-free in x+0x10/0x20','Read of size 8 at addr ffff8880','CPU: 1 PID: 77 Comm: x',' <TASK>','RAX: 0000000000000000 RBX: 0000000000000001'] as $i=>$line){check('debug-line-'.$i,CDCA_C2_CNA::debug($line));}
foreach(['A bug in the kernel lets a local user read memory.','The attacker needs a CPU with this feature.','Call the vendor for help.','Code: see the advisory for the changed function.'] as $i=>$line){check('plain-line-'.$i,!CDCA_C2_CNA::debug($line));}
// N-able, CVE-2026-134624: a build number that is a date.
check('date-build',$rows($get($record([['version'=>'0','lessThan'=>'20261121.1943','status'=>'affected']])))===[['before 20261121.1943','20261121.1943']]);

// Rule set /2: sentences, disclosure and the marker.
check('sentences',count(CDCA_C2_Story_Rules::sentences("One flaw allows access to it.\nNote: older releases are not evaluated. Yes. A second full sentence here!"))===2);
$snap=(object)['derivation_policy'=>'c2-story-derivation/9'];check('unknown-rules-refused',code(static fn()=>CDCA_C2_Story_Rules::applies($snap))==='UNSUPPORTED_PROTOCOL');check('no-marker-no-new-rules',!CDCA_C2_Story_Rules::applies(new stdClass())&&!CDCA_C2_Story_Rules::active()&&!in_array('cisa_kev',CDCA_C2_Story_Rules::claims()['fix'],true));
// A branch the record leaves open is said, not dropped: it is the one without help. The server's table stays empty, the page and the PC read the lines.
$lines=static fn(array $v,array $more=[])=>implode("\n",array_values(array_filter(explode("\n",$get($record($v,$more))['text']),static fn($l)=>str_contains($l,': affected '))));
$a=static fn(string $from,string $less,array $more=[])=>['version'=>$from,'lessThan'=>$less,'status'=>'affected']+$more;
$seen=$lines([$a('21.0.0','21.0.0.2'),$a('17.5.0','17.5.1.6'),$a('17.1.0','17.1.3.2'),$a('16.1.0','*')]);
check('open-branch-below-others '.$seen,str_contains($seen,'affected 16.1.0 and later 16.x releases.')&&substr_count($seen,': affected ')===4&&substr_count($seen,'fixed in')===3);
check('open-branch-within-a-major',str_contains($lines([$a('17.5.0','17.5.1.6'),$a('17.1.0','*')]),'affected 17.1.0 and later 17.1.x releases.'));
check('the-highest-branch-has-no-end',str_contains($lines([$a('16.1.0','16.1.5'),$a('17.1.0','*')]),'affected 17.1.0 and later.'));
check('open-from-the-start',str_contains($lines([$a('0','*')]),'affected all versions.')&&str_contains($lines([$a('0','7.4.*')]),'affected all 7.4.x versions.'));
check('an-open-range-gives-no-fix-to-the-table',$none([$a('21.0.0','21.0.0.2'),$a('16.1.0','*')]));
check('a-change-inside-ends-it',$rows($get($record([$a('2.0','*',['changes'=>[['at'=>'2.4.1','status'=>'unaffected']]])])))===[['2.0 before 2.4.1','2.4.1']]);
check('two-changes-end-nothing',$none([$a('2.0','*',['changes'=>[['at'=>'2.4.1','status'=>'unaffected'],['at'=>'2.6.0','status'=>'unaffected']]])]));
echo json_encode(['status'=>'PASS','cna_checks'=>$n]),"\n";
