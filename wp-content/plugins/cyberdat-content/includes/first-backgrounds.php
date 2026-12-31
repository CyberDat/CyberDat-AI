<?php
/**
 * wp cyberdat-content first-backgrounds [--apply]: drafts from before the day the first picture became the background by itself. The
 * list is what would change; --apply takes the way of a new draft, cdca_images_first(). Nothing is approved.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_First_Backgrounds {
 /** Jobs and test reservations that stay as they are. */
 private const HELD=[14,15,16,17,18,19];
 /** @return array{ready:list<array>,without:list<int>} drafts without a background, and those whose newest text has no finished pictures */
 public static function find(CDCA_Store $s,$svc=null): array {
  $svc??=cdca_images_service($s);$out=['ready'=>[],'without'=>[]];
  foreach($s->db->get_results("SELECT id,status FROM {$s->p}jobs WHERE is_test=0 AND status IN ('draft_ready','in_review') ORDER BY id",ARRAY_A) as $j){$id=(int)$j['id'];if(in_array($id,self::HELD,true)){continue;}
   $row=$s->db->get_row($s->db->prepare("SELECT * FROM {$s->p}versions WHERE job_id=%d ORDER BY version DESC LIMIT 1",$id),ARRAY_A);if(!$row||(int)$row['is_mock']||!cdca_images_v4($row)){continue;}
   try{$svc->selected($id,(int)$row['version'],$row['document_hash'],true);continue;}catch(CDCA_C2_Error $e){if($e->getMessage()!=='ILLUSTRATION_REQUIRED'){$out['without'][]=$id;continue;}}
   try{$batch=$svc->oldest($id,$svc->drawn($id,(int)$row['version'],$row['document_hash'])[0]);}catch(CDCA_C2_Error $e){$batch='';}
   if($batch===''){$out['without'][]=$id;continue;}
   $doc=json_decode($row['document'],true);$out['ready'][]=['job'=>$id,'version'=>(int)$row['version'],'status'=>$j['status'],'title'=>(string)($doc['headline']??$doc['hook']??''),'batch'=>$batch];
  }return $out;
 }
 public static function run(array $args,array $flags): void {
  global $wpdb;cdca_need(cdca_stage(),'stage_only');cdca_need(cdca_cover_active(),'cover_not_active');$s=new CDCA_Store();$found=self::find($s);$apply=!empty($flags['apply']);$done=0;
  foreach($found['ready'] as $r){$word=$apply?(cdca_images_first($s,$r['batch'])?'set':'NOT SET, see the PHP log'):'would be set';$done+=(int)($word==='set');WP_CLI::line('#'.$r['job'].' v'.$r['version'].' '.$r['status'].' '.$word.': '.$r['title']);}
  if($found['without']){WP_CLI::line('No finished picture for the newest text, left as they are: #'.implode(', #',$found['without']));}
  $n=count($found['ready']);if(!$apply){WP_CLI::success($n.' drafts without a background. Nothing was changed; --apply sets them.');return;}
  if($done<$n){WP_CLI::error($done.' of '.$n.' set.');}WP_CLI::success($done.' set.');
 }
}
if(defined('WP_CLI')&&WP_CLI&&class_exists('WP_CLI')){WP_CLI::add_command('cyberdat-content first-backgrounds',[CDCA_First_Backgrounds::class,'run'],['shortdesc'=>'Drafts without a background: list them; --apply gives each its first picture.']);}
