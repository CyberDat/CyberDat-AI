<?php
/**
 * The channel of AI News for the PC: the open addresses claim, complete and fail with the protocol ai-1. The keys, the origin, the
 * limit of requests and the switch of the owner are those of C2. A server without this file answers UNSUPPORTED_PROTOCOL, and a worker
 * that does not know the channel never asks: either side can be installed first.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_AI_API {
 public const PROTOCOL='ai-1';
 public function __construct(private CDCA_C2_Store $store) {}
 public function handle(string $action,string $raw,array $headers,array $transport): array {
  $id=null;$s=$this->store;
  try{
   $need=CDCA_C2_Error::need(...);$need(($transport['tls']??false)===true&&($transport['origin']??'')===$s->config->origin()&&($transport['path']??'')==='/wp-json/cyberdat-content/v2/'.$action&&($transport['query']??'')==='','WORKER_FORBIDDEN');
   $need(($transport['method']??'')==='POST','METHOD_NOT_ALLOWED');$need(($transport['basic_user']??'')===$s->config->basicUser(),'AUTH_REQUIRED');$need($s->config->enabled(),'CAPACITY_UNAVAILABLE');
   $worker=$headers['x-cyberdat-worker-id']??'';$key=$headers['x-cyberdat-key-id']??'';$token=$headers['x-cyberdat-worker-token']??'';$need($worker!==''&&$key!==''&&$token!=='','AUTH_REQUIRED');$s->chargeAuthenticated($worker,$key,$token);
   $need(strlen($raw)<=CDCA_C2_Limits::get('request_bytes'),'REQUEST_TOO_LARGE');$need(preg_match('~^application/json(?:;\s*charset=utf-8)?$~iD',$headers['content-type']??'')===1,'UNSUPPORTED_MEDIA_TYPE');
   $need(in_array($action,['claim','complete','fail'],true)&&CDCA_AI_Store::installed()&&function_exists('cdan_types'),'UNSUPPORTED_PROTOCOL');
   $b=CDCA_C2_JSON::decode($raw);$need($b instanceof stdClass&&is_string($b->request_id??null)&&preg_match('/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/D',$b->request_id)===1,'INVALID_SCHEMA');$id=$b->request_id;$need(($b->protocol??'')===self::PROTOCOL,'UNSUPPORTED_PROTOCOL');
   $task=static function()use($b,$need): array {$need(is_int($b->task_id??null)&&is_string($b->token??null)&&preg_match('/^[a-f0-9]{64}$/D',$b->token)===1,'INVALID_SCHEMA');return [$b->task_id,$b->token];};
   $answer=$s->runAuthenticated($worker,$key,$token,function()use($action,$worker,$key,$b,$s,$task,$need): array {
    $q=new CDCA_AI_Queue(new CDCA_AI_Store($s),$s);
    if($action==='claim'){return $s->mode()!=='running'?['task'=>null,'reason'=>'PAUSED']:$q->claim($worker);}
    [$n,$t]=$task();if($action==='fail'){$need(is_string($b->code??null),'INVALID_SCHEMA');return $q->fail($worker,$n,$t,$b->code);}
    $need(($b->result??null) instanceof stdClass,'INVALID_SCHEMA');return $q->complete($worker,$key,$n,$t,$b->result);
   },false);
   $body=['schema'=>'cyberdat-ai-news-'.$action.'/1','protocol'=>self::PROTOCOL,'request_id'=>$id]+$answer;$need(strlen(cdca_json($body))<=CDCA_C2_Limits::get('response_bytes'),'JOB_TOO_LARGE');return ['status'=>200,'headers'=>self::headers(),'body'=>$body];
  }catch(Throwable $e){
   if(!$e instanceof CDCA_C2_Error){if(!$e instanceof CDCA_Error){error_log('CyberDat AI News: '.get_class($e).' '.basename($e->getFile()).':'.$e->getLine());}$e=new CDCA_C2_Error($e instanceof CDCA_Error?($e->getMessage()==='worker_rate_limit'?'RATE_LIMITED':'DATABASE_UNAVAILABLE'):'INTERNAL_ERROR');}
   $retry=$e->retryable?CDCA_C2_Limits::get('backoff_seconds'):null;return ['status'=>$e->http,'headers'=>self::headers()+($retry?['Retry-After'=>(string)$retry]:[]),'body'=>['schema'=>'cyberdat-content-error/'.self::PROTOCOL,'protocol'=>self::PROTOCOL,'request_id'=>$id,'error'=>['code'=>$e->getMessage(),'message'=>$e->safeMessage(),'retryable'=>$e->retryable,'retry_after_seconds'=>$retry,'field'=>$e->field]]];
  }
 }
 private static function headers(): array {return ['Content-Type'=>'application/json; charset=utf-8','Cache-Control'=>'no-store','X-Robots-Tag'=>'noindex, nofollow','X-CyberDat-Protocol'=>self::PROTOCOL];}
}
