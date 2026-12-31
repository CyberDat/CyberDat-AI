<?php
/**
 * The channel of the translations for the PC: the open addresses status, claim and complete with the protocol tr-1, beside C2. The keys,
 * the origin, the limit of requests and the switch of the owner are those of C2. Without the tables it answers UNSUPPORTED_PROTOCOL,
 * and a worker that does not know the channel never asks: either side can be installed first.
 */
declare(strict_types=1);
defined('ABSPATH') || exit;
final class CDCA_TG_API {
 public const PROTOCOL='tr-1';
 public function __construct(private CDCA_C2_Store $store) {}
 public function handle(string $action,string $raw,array $headers,array $transport): array {
  $id=null;$s=$this->store;
  try{
   $need=CDCA_C2_Error::need(...);$need(($transport['tls']??false)===true&&($transport['origin']??'')===$s->config->origin()&&($transport['path']??'')==='/wp-json/cyberdat-content/v2/'.$action&&($transport['query']??'')==='','WORKER_FORBIDDEN');
   $need(($transport['method']??'')==='POST','METHOD_NOT_ALLOWED');$need(($transport['basic_user']??'')===$s->config->basicUser(),'AUTH_REQUIRED');$need($s->config->enabled(),'CAPACITY_UNAVAILABLE');
   $worker=$headers['x-cyberdat-worker-id']??'';$key=$headers['x-cyberdat-key-id']??'';$token=$headers['x-cyberdat-worker-token']??'';$need($worker!==''&&$key!==''&&$token!=='','AUTH_REQUIRED');$s->chargeAuthenticated($worker,$key,$token);
   $need(strlen($raw)<=CDCA_C2_Limits::get('request_bytes'),'REQUEST_TOO_LARGE');$need(preg_match('~^application/json(?:;\s*charset=utf-8)?$~iD',$headers['content-type']??'')===1,'UNSUPPORTED_MEDIA_TYPE');
   $need(in_array($action,['status','claim','complete'],true)&&CDCA_TG_Store::installed(),'UNSUPPORTED_PROTOCOL');
   $b=CDCA_C2_JSON::decode($raw);$need($b instanceof stdClass&&is_string($b->request_id??null)&&preg_match('/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/D',$b->request_id)===1,'INVALID_SCHEMA');$id=$b->request_id;$need(($b->protocol??'')===self::PROTOCOL,'UNSUPPORTED_PROTOCOL');
   $job=$b->job_id??null;$need(is_int($job)&&$job>0||$job===null&&$action==='claim','INVALID_SCHEMA');
   $answer=$s->runAuthenticated($worker,$key,$token,function()use($action,$b,$s,$job,$need): array {
    $t=new CDCA_TG_Store($s);
    if($action==='status'){$j=$t->rows("SELECT * FROM {$s->p}jobs WHERE id=%d",$job)[0]??null;return ['telegram'=>$j!==null&&CDCA_TG_Store::enabled()&&CDCA_TG_Store::alive($s->now())&&$t->covers($j,$t->version($job))];}
    if($action==='claim'){if($s->mode()!=='running'){return ['task'=>null,'reason'=>'PAUSED'];}$task=$t->claim($job);return ['task'=>$task,'reason'=>$task?'':'nothing_waiting'];}
    $need(is_int($b->version??null)&&is_string($b->texts_sha256??null)&&preg_match('/^[a-f0-9]{64}$/D',$b->texts_sha256)===1&&is_string($b->model??null)&&($b->texts??null) instanceof stdClass,'INVALID_SCHEMA');
    return ['kept'=>$t->keep($job,$b->version,$b->texts_sha256,$b->model,(array)$b->texts)];
   },false);
   $body=['schema'=>'cyberdat-translation-'.$action.'/1','protocol'=>self::PROTOCOL,'request_id'=>$id]+$answer;$need(strlen(cdca_json($body))<=CDCA_C2_Limits::get('response_bytes'),'JOB_TOO_LARGE');return ['status'=>200,'headers'=>self::headers(),'body'=>$body];
  }catch(Throwable $e){
   if(!$e instanceof CDCA_C2_Error){if(!$e instanceof CDCA_Error){error_log('CyberDat Telegram: '.get_class($e).' '.basename($e->getFile()).':'.$e->getLine());}$e=new CDCA_C2_Error($e instanceof CDCA_Error?($e->getMessage()==='worker_rate_limit'?'RATE_LIMITED':'DATABASE_UNAVAILABLE'):'INTERNAL_ERROR');}
   $retry=$e->retryable?CDCA_C2_Limits::get('backoff_seconds'):null;return ['status'=>$e->http,'headers'=>self::headers()+($retry?['Retry-After'=>(string)$retry]:[]),'body'=>['schema'=>'cyberdat-content-error/'.self::PROTOCOL,'protocol'=>self::PROTOCOL,'request_id'=>$id,'error'=>['code'=>$e->getMessage(),'message'=>$e->safeMessage(),'retryable'=>$e->retryable,'retry_after_seconds'=>$retry,'field'=>$e->field]]];
  }
 }
 private static function headers(): array {return ['Content-Type'=>'application/json; charset=utf-8','Cache-Control'=>'no-store','X-Robots-Tag'=>'noindex, nofollow','X-CyberDat-Protocol'=>self::PROTOCOL];}
}
