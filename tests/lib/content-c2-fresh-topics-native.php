<?php
// Fresh topics only (owner 29.12): a KEV topic counts from the day CISA added it, any other from its first official publication. Synthetic records; zero network.
$ftNow=$now;$ftDays=CDCA_C2_Auto_Policy::data()['candidate_age_days'];$db->query("UPDATE {$research}items SET active=0");
$ftRow=static function(int $id,string $source,array $cves,?string $published,?string $added=null)use($db,$research,&$now): void {$raw=['source'=>$source,'source_id'=>'fresh-'.$id,'canonical_url'=>'https://source.example/'.$id,'original_title'=>'Synthetic record '.$id,'summary'=>'Synthetic.','cve_ids'=>$cves]+($published===null?[]:['published'=>$published]);if($source==='kev'){$raw['cisa_original']=$added===null?[]:['dateAdded'=>$added];}$db->insert($research.'items',['id'=>$id,'source'=>$source,'payload'=>cdca_json($raw),'content_hash'=>cdca_hash($raw),'canonical_url'=>$raw['canonical_url'],'priority'=>80,'manual_priority'=>null,'active'=>1,'kev_confirmed'=>(int)($source==='kev'),'first_seen'=>$now,'last_seen'=>'','editorial_status'=>'new','approved_hash'=>'','severity'=>'High','reasons'=>'[]']);foreach($cves as $cve){$db->insert($research.'cves',['item_id'=>$id,'cve'=>$cve]);}};
$ftDay=static fn(int $ago)=>gmdate('Y-m-d',$now-86400*$ago);$ftAt=static fn(int $ago)=>$ftDay($ago).'T00:00:00Z';
$ftRow(7001,'kev',['CVE-2026-50001'],$ftAt(2),$ftDay(2));$ftRow(7002,'kev',['CVE-2026-50002'],$ftAt($ftDays),$ftDay($ftDays));$ftRow(7003,'kev',['CVE-2026-50003'],$ftAt($ftDays+1),$ftDay($ftDays+1));
// News of today about a CVE that CISA listed long ago, the way SharePoint and Brotli came back.
$ftRow(7004,'kev',['CVE-2026-50004'],$ftAt(160),$ftDay(160));$ftRow(7005,'bleepingcomputer',['CVE-2026-50004'],$ftAt(0));$db->query("UPDATE {$research}items SET kev_confirmed=1 WHERE id=7005");
$ftRow(7006,'nvd',['CVE-2026-50006'],$ftAt(1));$ftRow(7007,'nvd',['CVE-2026-50007'],$ftAt(40));$ftRow(7008,'securityweek',['CVE-2026-50007'],$ftAt(1));$ftRow(7009,'securityweek',['CVE-2026-50009'],$ftAt(1));$ftRow(7010,'talos',[],$ftAt(3));$ftRow(7011,'talos',[],null);
// Listed, but the entry has no day: the date of NVD is not put in its place.
$ftRow(7012,'kev',['CVE-2026-50012'],$ftAt(1));$ftRow(7013,'nvd',['CVE-2026-50012'],$ftAt(1));
$ftTopics=$auto->topics();$ftIds=array_map('intval',array_column($auto->candidates(),'id'));$ftWhy=[];foreach($ftTopics['refused'] as $r){$ftWhy[(int)$r['row']['id']]=$r['code'];}ksort($ftWhy);
ok('fresh-topics-newest-first '.json_encode($ftIds),$ftIds===[7006,7001,7010,7002]);
ok('fresh-refusals '.json_encode($ftWhy),$ftWhy===[7005=>'TOPIC_TOO_OLD',7008=>'TOPIC_TOO_OLD',7009=>'TOPIC_NO_DATE',7011=>'TOPIC_NO_DATE',7012=>'TOPIC_NO_DATE',7013=>'TOPIC_NO_DATE']);
ok('fresh-age-lives-in-the-policy',$ftDays===7&&!preg_match('/86400\*(?:7|30)\b/',(string)file_get_contents($p.'/includes/c2/auto-import.php')));
$ftJournal=static fn()=>$db->get_results("SELECT research_item,decision,code,detail FROM {$prefix}c2_import_audit WHERE code LIKE 'TOPIC_%' ORDER BY id",ARRAY_A);$ftNone=static function(){throw new CDCA_C2_Auto_Error('ARTICLE_EVIDENCE_INSUFFICIENT');};
if(!(int)$auto->control()['enabled']){$auto->configure(true,6,'08:00',(int)$auto->control()['revision'],'user:1');}
$auto->tick(true,$ftNone);ok('fresh-dry-run-writes-nothing',$ftJournal()===[]);$auto->tick(false,$ftNone);$ftFirst=$ftJournal();$auto->tick(false,$ftNone);
ok('fresh-refusal-is-in-the-journal-once',count($ftFirst)===6&&$ftJournal()===$ftFirst&&!array_filter($ftFirst,static fn($r)=>$r['decision']!=='skipped'));
$ftDetail=json_decode($ftFirst[array_search('7005',array_map('strval',array_column($ftFirst,'research_item')),true)]['detail'],true);ok('fresh-journal-names-the-date',$ftDetail['basis']==='kev'&&$ftDetail['topic_date']===$ftDay(160)&&$ftDetail['age_days']===7);
// The day arrives later: the topic is read at once, the earlier refusal does not hold it.
$ftRow(7014,'nvd',['CVE-2026-50009'],$ftAt(1));ok('fresh-topic-with-a-date-is-back',in_array(7009,array_map('intval',array_column($auto->candidates(),'id')),true)&&!$auto->recentCard(['decision'=>'skipped','created'=>$now,'detail'=>$ftFirst[0]['detail']]));
$db->query("DELETE FROM {$research}items WHERE id BETWEEN 7001 AND 7014");$db->query("DELETE FROM {$research}cves WHERE item_id BETWEEN 7001 AND 7014");$now=$ftNow;
