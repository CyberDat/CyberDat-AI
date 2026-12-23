<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** The production validator and queue paths, using a reserved synthetic table namespace only. */
final class CDCA_C2_Canary {
    public const TABLES=['jobs','versions','events','agents','c2_workers','c2_keys','c2_control','c2_jobs','c2_snapshots','c2_attempts','c2_receipts','c2_variants'];
    public static function run($db,CDCA_C2_Config $config,?int $now=null): array {
        CDCA_C2_Error::need(PHP_SAPI==='cli'&&((defined('WP_CLI')&&WP_CLI)||(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST)),'WORKER_FORBIDDEN');
        if(!defined('CDCA_C2_ISOLATED_TEST')){require_once __DIR__.'/image-health.php';CDCA_C2_Image_Health::check();}
        if(!defined('CDCA_C2_ISOLATED_TEST')){define('CDCA_C2_ISOLATED_TEST',true);}
        $now??=time();$prefix=$db->prefix.'cdca_canary_';CDCA_C2_Error::need((bool)preg_match('/^[a-zA-Z0-9_]+_cdca_canary_$/D',$prefix),'WORKER_FORBIDDEN');
        $lock='cdca_canary_'.substr(hash('sha256',$prefix),0,32);CDCA_C2_Error::need((int)$db->get_var($db->prepare('SELECT GET_LOCK(%s,0)',$lock))===1,'CAPACITY_UNAVAILABLE');
        try{
        // Never reuse the real queue, mutate its control, call Research, or create a WordPress post.
        foreach(array_merge(CDCA_Store::schemas($prefix,$db->get_charset_collate()),CDCA_C2_Store::c2Schemas($prefix,$db->get_charset_collate())) as $sql){CDCA_C2_Error::need($db->query(preg_replace('/^CREATE TABLE /','CREATE TABLE IF NOT EXISTS ',$sql))!==false,'DATABASE_UNAVAILABLE');}
        foreach(self::TABLES as $table){CDCA_C2_Error::need($db->query('DELETE FROM '.$prefix.$table)!==false,'DATABASE_UNAVAILABLE');}
        $fixture=json_decode(file_get_contents(dirname(__DIR__,2).'/resources/c2/canary.json'));
        $input=$fixture->input;$input->generation->allowed_models=$config->models();$input->job_id=1;$input->revision=1;$schema=CDCA_C2_Schema::article31();$facts=new CDCA_C2_Facts($schema->caps());
        $uuid=static function(){$x=random_bytes(16);$x[6]=chr((ord($x[6])&15)|64);$x[8]=chr((ord($x[8])&63)|128);$h=bin2hex($x);return substr($h,0,8).'-'.substr($h,8,4).'-'.substr($h,12,4).'-'.substr($h,16,4).'-'.substr($h,20);};
        // Synthetic fixture provenance is clock-shifted; it never claims real model inference occurred.
        $result=$fixture->result;$p=$result->provenance;$models=[];foreach($config->models() as $m){$models[$m->name]=$m->digest;}$p->model_digest=$models[$p->model];foreach($p->calls as $call){$call->model_digest=$models[$call->model];}$delta=$now-strtotime($p->completed_at);$p->started_at=gmdate('Y-m-d\TH:i:s\Z',strtotime($p->started_at)+$delta);$p->completed_at=gmdate('Y-m-d\TH:i:s\Z',$now);
        $store=new CDCA_C2_Store($config,$schema,$facts,$db,$prefix,fn()=>$now,fn($j)=>true,$uuid);$api=new CDCA_C2_API($store);
        $db->insert($prefix.'c2_control',['id'=>1,'mode'=>'paused','revision'=>1,'updated'=>$now]);
        $db->insert($prefix.'jobs',['id'=>1,'job_key'=>hash('sha256','synthetic-canary'),'topic_id'=>hash('sha256','synthetic-canary'),'source_hash'=>hash('sha256','synthetic-canary'),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'revision'=>1,'created'=>$now,'updated'=>$now]);
        $store->freeze(1,$input,hash('sha256','synthetic-legacy'),'system:synthetic-canary',true);
        $worker='synthetic-canary';$key=$uuid();$token=bin2hex(random_bytes(32));$store->operatorIssue($worker,$key,hash('sha256',$token),'system:synthetic-canary');$store->operatorMode('running');
        $headers=['x-cyberdat-worker-id'=>$worker,'x-cyberdat-key-id'=>$key,'x-cyberdat-worker-token'=>$token,'x-cyberdat-protocol'=>'2.3','content-type'=>'application/json','accept'=>'application/json','accept-encoding'=>'identity'];
        $call=static function($action,$body)use($api,$headers,$config){$o=$api->handle($action,CDCA_C2_JSON::canonical($body),$headers,['tls'=>true,'origin'=>$config->origin(),'path'=>'/wp-json/cyberdat-content/v2/'.$action,'query'=>'','method'=>'POST','basic_user'=>$config->basicUser()]);CDCA_C2_Error::need($o['status']===200,'SYSTEM_ERROR');return $o['body'];};
            $claim=$fixture->claim;$claim->request_id=$uuid();$claim->claim_id=$uuid();$job=$call('claim',$claim)->job;CDCA_C2_Error::need($job!==null,'SYSTEM_ERROR');
            $identity=(object)['job_id'=>1,'lease_id'=>$job->lease->lease_id,'lease_token'=>$job->lease->lease_token,'attempt'=>1,'input_sha256'=>$job->input_sha256];
            $call('heartbeat',(object)['schema'=>'cyberdat-content-heartbeat-request/2.3','protocol'=>'2.3','request_id'=>$uuid(),'identity'=>$identity,'phase'=>'verify']);
            $result->input_sha256=$job->input_sha256;$result->evidence_sha256=$job->input->evidence_sha256;
            $request=(object)['schema'=>'cyberdat-content-validate-request/2.3','protocol'=>'2.3','request_id'=>$uuid(),'submission_id'=>$uuid(),'identity'=>$identity,'result'=>$result];
            $call('validate',$request);CDCA_C2_Error::need((int)$db->get_var('SELECT COUNT(*) FROM '.$prefix.'versions')===0&&$store->read(1)['attempts']==1,'SYSTEM_ERROR');
            $request->schema='cyberdat-content-complete-request/2.3';$request->request_id=$uuid();$ack=$call('complete',$request);
            CDCA_C2_Error::need($ack->state==='draft_ready'&&(int)$db->get_var('SELECT COUNT(*) FROM '.$prefix.'versions')===1,'SYSTEM_ERROR');
            $again=$call('complete',$request);CDCA_C2_Error::need($again->idempotent===true,'SYSTEM_ERROR');
            $status=$fixture->status;$status->request_id=$uuid();$call('status',$status);$store->operatorRevoke($worker,$key);$store->operatorMode('paused');
            $output=['status'=>'PASS','synthetic'=>true,'path'=>['freeze','claim','heartbeat','validate','complete','idempotent-complete','status'],'state'=>'draft_ready','publication'=>false,'model_called'=>false,'isolated_tables'=>count(self::TABLES),'at'=>gmdate('Y-m-d\TH:i:s\Z',$now)];
        }finally{
            $token=null;foreach(self::TABLES as $table){$db->query('DELETE FROM '.$prefix.$table);}$db->get_var($db->prepare('SELECT RELEASE_LOCK(%s)',$lock));
        }
        return $output;
    }
}
