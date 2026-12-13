<?php
define('ABSPATH',__DIR__.'/');
require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/contracts.php';
require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/cover/policy.php';
require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/publication-policy.php';
$checks=[];
function pubCheck($name,$ok){global $checks;$checks[$name]=$ok;if(!$ok){throw new RuntimeException($name);}}
function pubError($code,$fn){try{$fn();return false;}catch(CDCA_Error $e){return $e->getMessage()===$code;}}
$p=CDCA_Publication_Policy::class;$slots=$p::DEFAULT_SLOTS;
pubCheck('five-default-slots',$slots===['08:00','11:00','14:00','17:00','20:00']);
pubCheck('sorted-settings',$p::slots(['20:00','08:00'])===['08:00','20:00']);
foreach ([[],['08:00','08:00'],['24:00'],['8:00'],['08:60'],['00:00Z'],['<script>'],[null]] as $i=>$v){pubCheck('invalid-slots-'.$i,pubError('publication_slots',fn()=>$p::slots($v)));}
$winter=strtotime('2026-12-13T06:59:59Z');$summer=strtotime('2026-06-13T05:59:59Z');
pubCheck('winter-8-berlin-is-7utc',$p::next($winter,$slots,[])===strtotime('2026-12-13T07:00:00Z'));
pubCheck('summer-8-berlin-is-6utc',$p::next($summer,$slots,[])===strtotime('2026-06-13T06:00:00Z'));
pubCheck('occupied-advances',$p::next($winter,$slots,[strtotime('2026-12-13T07:00:00Z')])===strtotime('2026-12-13T10:00:00Z'));
pubCheck('exact-time-advances',$p::next(strtotime('2026-12-13T07:00:00Z'),$slots,[])===strtotime('2026-12-13T10:00:00Z'));
pubCheck('after-last-next-day',$p::label($p::next(strtotime('2026-12-13T19:00:01Z'),$slots,[]))==='2026-12-14 08:00 CET');
$spring=$p::calendar(strtotime('2027-03-28T00:00:00Z'),['02:30'],1);
pubCheck('nonexistent-dst-slot-skipped',$spring===[]);
$autumn=$p::calendar(strtotime('2027-10-30T22:00:00Z'),['02:30'],1);
pubCheck('ambiguous-dst-one-slot',count($autumn)===1);
pubCheck('weekday-and-weekend',count($p::calendar($winter,$slots,7))===35);
$doc=['schema'=>'cyberdat-content-document/4','key_facts'=>['status'=>'known_exploited','product'=>'Synthetic','cve'=>'CVE-2026-10001']];
pubCheck('kev-is-urgent',$p::urgent($doc,['sources'=>[['id'=>'S1','role'=>'cisa_kev']]]));
pubCheck('no-kev-not-urgent',!$p::urgent($doc,['sources'=>[]]));
$doc['key_facts']['status']='reported';
pubCheck('zero-day-is-evidence-bound',$p::urgent($doc,['sources'=>[['id'=>'S1','role'=>'vendor_advisory']],'admission'=>['basis'=>[['reason'=>'ZERO_DAY','source_id'=>'S1','fragment_ids'=>['E1']]]]]));
pubCheck('zero-day-no-source-denied',!$p::urgent($doc,['sources'=>[],'admission'=>['basis'=>[['reason'=>'ZERO_DAY','source_id'=>'S1','fragment_ids'=>['E1']]]]]));
pubCheck('calendar-full-is-safe',pubError('publication_calendar_full',fn()=>$p::next($winter,$slots,$p::calendar($winter,$slots))));
date_default_timezone_set('Pacific/Honolulu');pubCheck('server-zone-ignored',$p::next($winter,$slots,[])===strtotime('2026-12-13T07:00:00Z'));
echo json_encode(['pass'=>count($checks),'total'=>count($checks),'checks'=>$checks],JSON_PRETTY_PRINT),"\n";
