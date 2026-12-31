<?php
/**
 * Jobs of the queue whose source changed (owner 31.12). Runs in the cycle of the automatic import, before it answers the requests for new
 * material, so nobody has to press anything:
 *
 *  technical change   the job goes out as it is
 *  a real change      a request for new material, the same one as the button leaves; CDCA_C2_Rewrite::collect() answers it with recollect()
 *  a reason to refuse the job becomes Rejected, and the reason is kept for the card
 *
 * Jobs that stood with INPUT_CHANGED before go the same way. An input that is damaged is left to a person, and one job never stops the others.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_C2_Source_Queue {
 public const ACTOR='c2-auto-import';
 public const HELD='INPUT_CHANGED';
 private const JOBS=100;
 /** Made by the automatic import, or of the format the worker takes. The pilot jobs of December are neither. */
 private static function jobs(CDCA_Store $s): array {
  $import=$s->db->get_var($s->db->prepare('SHOW TABLES LIKE %s',$s->db->esc_like($s->p.'c2_imports')))===$s->p.'c2_imports'?"EXISTS (SELECT 1 FROM {$s->p}c2_imports i WHERE i.job_id=j.id AND i.research_item>0)":'1=0';
  $rows=$s->db->get_results($s->db->prepare("SELECT j.id FROM {$s->p}jobs j JOIN {$s->p}c2_jobs m ON m.job_id=j.id JOIN {$s->p}c2_snapshots n ON n.job_id=m.job_id AND n.revision=m.snapshot_revision
   WHERE j.is_test=0 AND j.research_item>0 AND j.template<>'ai_news' AND m.lease_id='' AND m.parent_revision=j.revision AND (j.status='queued' AND m.blocked IN ('',%s) OR j.status='system_error' AND m.blocked=%s)
   AND ({$import} OR JSON_UNQUOTE(JSON_EXTRACT(CASE WHEN JSON_VALID(n.input_json) THEN n.input_json ELSE '{}' END,'$.brief.schema'))=%s) ORDER BY j.updated,j.id LIMIT %d",self::HELD,self::HELD,CDCA_C2_Rewrite::BRIEF,self::JOBS),ARRAY_A);
  cdca_need(!$s->db->last_error,'content_database');return array_map('intval',array_column($rows,'id'));
 }
 /** @return list<array{job_id:int,done:string}> */
 public static function sweep(CDCA_C2_Store $s): array {
  $out=[];foreach(self::jobs($s) as $id){
   try{$done=self::one($s,$id);}catch(Throwable $e){$done='error:'.CDCA_C2_Auto_Trace::code($e,'SOURCE_QUEUE_FAILED');}
   if($done!==''){$out[]=['job_id'=>$id,'done'=>$done];}
  }return $out;
 }
 private static function one(CDCA_C2_Store $s,int $id): string {
  $state=$s->sourceState($id);$j=$s->read($id);$held=$s->db->get_var($s->db->prepare("SELECT blocked FROM {$s->p}c2_jobs WHERE job_id=%d",$id))===self::HELD;
  if($state==='damaged'){return '';}
  if($state==='refused'){self::reject($s,$j);return 'rejected';}
  if($state==='changed'||$state==='models'){if(!$held||$j['status']!=='queued'){self::hold($s,$j);$j=$s->read($id);}return CDCA_C2_Rewrite::renew($s,$j,CDCA_Source_Change::mark($s,$j))?'asked':'';}
  if(!$held){return '';}
  $s->tx(static function()use($s,$j,$id): void {
   $now=$s->read($id,true);cdca_need((int)$now['revision']===(int)$j['revision']&&$now['status']===$j['status'],'stale_review');$rev=(int)$now['revision']+1;
   $s->write($id,['status'=>'queued','revision'=>$rev,'last_error'=>'','updated'=>$s->now()]);cdca_need($s->db->update($s->p.'c2_jobs',['blocked'=>'','parent_revision'=>$rev],['job_id'=>$id])!==false,'content_database');$s->event($id,'c2_source_unblocked',$now['status'],'queued',self::ACTOR);
  });return 'queued';
 }
 /** Out of reach of the worker until the new material is there. */
 private static function hold(CDCA_C2_Store $s,array $j): void {
  $s->tx(static function()use($s,$j): void {$id=(int)$j['id'];$now=$s->read($id,true);cdca_need((int)$now['revision']===(int)$j['revision']&&$now['status']===$j['status'],'stale_review');$s->holdSource($now);});
 }
 private static function reject(CDCA_C2_Store $s,array $j): void {
  $id=(int)$j['id'];$s->tx(static function()use($s,$j,$id): void {
   $now=$s->read($id,true);cdca_need((int)$now['revision']===(int)$j['revision']&&$now['status']===$j['status'],'stale_review');$why=CDCA_Source_Change::look($s,$now,null,false)['refused'];cdca_need($why!=='','stale_review');
   $s->write($id,['status'=>'rejected','revision'=>(int)$now['revision']+1,'last_error'=>'','next_attempt'=>0,'lease_until'=>0,'lease_hash'=>'','worker_id'=>'','updated'=>$s->now()]);$s->event($id,'c2_source_rejected',$now['status'],'rejected',self::ACTOR);
   $ack=cdca_json(['reason'=>$why,'from'=>$now['status'],'revision'=>(int)$now['revision']+1]);
   cdca_need($s->db->insert($s->p.'c2_receipts',['receipt_key'=>hash('sha256','source-drop:'.$id.':'.$now['revision']),'worker_id'=>self::ACTOR,'operation'=>'source_drop','job_id'=>$id,'body_hash'=>hash('sha256',$ack),'ack'=>$ack,'created'=>$s->now(),'expires_at'=>null])!==false,'content_database');
  });if(function_exists('cdca_preview_reconcile')){cdca_preview_reconcile($id,$s);}
 }
 /** Why the server itself turned this job down, for the card; an earlier refusal of a job that lives again is history. */
 public static function refused(CDCA_Store $s,array $job): string {
  if($job['status']!=='rejected'){return '';}$row=$s->db->get_var($s->db->prepare("SELECT ack FROM {$s->p}c2_receipts WHERE operation='source_drop' AND job_id=%d ORDER BY created DESC LIMIT 1",$job['id']));
  $ack=is_string($row)?json_decode($row,true):null;return is_array($ack)&&(int)$ack['revision']===(int)$job['revision']?(string)$ack['reason']:'';
 }
}
