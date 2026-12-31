<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/wake-watch.php';

/** A transport-independent boundary; WordPress adapter below supplies trusted transport facts. */
final class CDCA_C2_API {
    public function __construct(private CDCA_C2_Store $store) {}
    public function handle(string $action,string $raw,array $headers,array $transport): array {
        $id=null;$validated=false;$protocol=$this->store->schema->protocol();$policy=$this->store->schema->factsPolicy();
        try{
            CDCA_C2_Error::need(($transport['tls']??false)===true&&($transport['origin']??'')===$this->store->config->origin(),'WORKER_FORBIDDEN');
            CDCA_C2_Error::need(($transport['path']??'')==='/wp-json/cyberdat-content/v2/'.$action&&($transport['query']??'')===''&&in_array($action,['claim','heartbeat','complete','fail','status','validate'],true),'WORKER_FORBIDDEN');
            CDCA_C2_Error::need(($transport['method']??'')==='POST','METHOD_NOT_ALLOWED');
            CDCA_C2_Error::need(($transport['basic_user']??'')===$this->store->config->basicUser(),'AUTH_REQUIRED');
            CDCA_C2_Error::need($this->store->config->enabled(),'CAPACITY_UNAVAILABLE');
            $worker=$headers['x-cyberdat-worker-id']??'';$key=$headers['x-cyberdat-key-id']??'';$token=$headers['x-cyberdat-worker-token']??'';
            CDCA_C2_Error::need($worker!==''&&$key!==''&&$token!=='','AUTH_REQUIRED');
            $this->store->chargeAuthenticated($worker,$key,$token);
            CDCA_C2_Error::need(strlen($raw)<=CDCA_C2_Limits::get('request_bytes'),'REQUEST_TOO_LARGE');
            CDCA_C2_Error::need((bool)preg_match('~^application/json(?:;\s*charset=utf-8)?$~iD',$headers['content-type']??'')&&($headers['accept']??'')==='application/json'&&($headers['accept-encoding']??'')==='identity'&&in_array($headers['content-encoding']??'',['','identity'],true),'UNSUPPORTED_MEDIA_TYPE');
            CDCA_C2_Error::need(($headers['x-cyberdat-protocol']??'')===$protocol,'UNSUPPORTED_PROTOCOL');
            $body=CDCA_C2_JSON::decode($raw);CDCA_C2_Error::need($body instanceof stdClass,'INVALID_SCHEMA');
            if(isset($body->request_id)&&is_string($body->request_id)&&preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D',$body->request_id)){$id=$body->request_id;}
            CDCA_C2_Error::need(($body->protocol??null)===$protocol,'UNSUPPORTED_PROTOCOL');
            if(isset($body->capabilities)&&is_object($body->capabilities)&&is_array($body->capabilities->protocols??null)&&is_array($body->capabilities->facts_policies??null)){
                CDCA_C2_Error::need(in_array($protocol,$body->capabilities->protocols??[],true)&&in_array($policy,$body->capabilities->facts_policies??[],true),'UNSUPPORTED_PROTOCOL');
            }
            if(in_array($protocol,['2.3','2.4','2.5'],true)&&isset($body->capabilities)){CDCA_C2_Error::need(in_array('c2-context/2',$body->capabilities->context_revisions??[],true)&&in_array($protocol==='2.5'?'6':($protocol==='2.4'?'5':'4'),$body->capabilities->document_revisions??[],true)&&in_array($this->store->imagePolicy,$body->capabilities->illustrations_policies??[],true),'UNSUPPORTED_PROTOCOL');}
            if($protocol==='2.2'&&isset($body->capabilities)){CDCA_C2_Error::need(in_array('c2-context/1',$body->capabilities->context_revisions??[],true)&&in_array('3',$body->capabilities->document_revisions??[],true),'UNSUPPORTED_PROTOCOL');}
            if(isset($body->result->local_checks->policy)){CDCA_C2_Error::need($body->result->local_checks->policy===($protocol==='2.5'&&CDCA_C2_Page::is($body->result->document??null)?CDCA_C2_Page::POLICY:$policy),'UNSUPPORTED_PROTOCOL');}
            $this->store->schema->validate($action.'.schema.json#/$defs/request',$body);
            $validated=true;
            $answer=$this->store->runAuthenticated($worker,$key,$token,function($k)use($action,$worker,$body,$id,$protocol){$answer=match($action){
                'claim'=>$this->store->claimV2($worker,$body,$k),'heartbeat'=>$this->store->heartbeatV2($worker,$body),'complete'=>$this->store->completeV2($worker,$body),'validate'=>$this->store->validateV2($worker,$body),'fail'=>$this->store->failV2($worker,$body),'status'=>$this->store->statusV2($worker,$k),
            };
                if($answer instanceof CDCA_C2_Error){return $answer;}
                $response=(object)array_merge(['schema'=>'cyberdat-content-'.$action.'-response/'.$protocol,'protocol'=>$protocol,'request_id'=>$id],get_object_vars($answer));
                $this->store->schema->validate($action.'.schema.json#/$defs/response',$response);
                CDCA_C2_Error::need(strlen(CDCA_C2_JSON::canonical($response))<=CDCA_C2_Limits::get('response_bytes'),'JOB_TOO_LARGE');return $response;
            },false);
            // Persist a blocked oversize/stale job, but never a successful lease, before reporting its error.
            if($answer instanceof CDCA_C2_Error){throw $answer;}
            if($action==='fail'&&($answer->disposition??'')==='hold'){CDCA_C2_Guardrails::alert((int)$answer->job_id,'WORKER_INPUT_UNREADABLE_HOLD');}
            CDCA_C2_Wake_Watch::observe($worker,$action,$action==='status'&&isset($body->wake)?$body->wake->enabled:null);
            return ['status'=>200,'headers'=>self::headers($protocol,$this->store->imagePolicy),'body'=>$answer];
        }catch(Throwable $e){
            $systemFault=(!($e instanceof CDCA_C2_Error)&&!($e instanceof CDCA_Error))||($e instanceof CDCA_C2_Error&&$e->getMessage()==='SYSTEM_ERROR');
            if($systemFault&&$validated&&in_array($action,['complete','validate'],true)&&isset($body->identity)){
                try{
                    $reason=$e instanceof CDCA_C2_Error?'CONTRACT_DRIFT':'INTERNAL_ERROR';
                    // /validate is a true dry-run: it reports the fault but never changes job/attempt/audit.
                    if($action==='complete'){$this->store->runAuthenticated($worker,$key,$token,fn()=>$this->store->systemFailureV2($worker,$body->identity,$reason),false);CDCA_C2_Guardrails::alert((int)$body->identity->job_id,$reason);}
                    $e=new CDCA_C2_Error('SYSTEM_ERROR');
                }catch(Throwable $holdFailure){$e=new CDCA_C2_Error('SYSTEM_ERROR');error_log('CyberDat C2: system-error hold unavailable.');}
            }
            if($e instanceof CDCA_Error){$code=$e->getMessage()==='worker_rate_limit'?'RATE_LIMITED':'DATABASE_UNAVAILABLE';$e=new CDCA_C2_Error($code);}
            if(!$e instanceof CDCA_C2_Error){$e=new CDCA_C2_Error('INTERNAL_ERROR');}
            if($validated&&$action==='complete'&&$e->http===422){
                try{$this->store->runAuthenticated($worker,$key,$token,fn()=>$this->store->rejectionV2($worker,$body->identity,$e->getMessage()),false);}catch(Throwable $auditFailure){error_log('CyberDat Content C2: rejection audit unavailable.');}
            }
            $headers=self::headers($protocol,$this->store->imagePolicy);if($e->retryable){$headers['Retry-After']=(string)CDCA_C2_Limits::get('backoff_seconds');}if($e->http===405){$headers['Allow']='POST';}
            if($e->http===426){$headers['X-CyberDat-Supported-Protocols']=$protocol;$headers['X-CyberDat-Supported-Facts-Policies']=$policy;}
            $body=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-error/'.$protocol,'protocol'=>$protocol,'request_id'=>$id,'error'=>['code'=>$e->getMessage(),'message'=>$e->safeMessage(),'retryable'=>$e->retryable,'retry_after_seconds'=>$e->retryable?CDCA_C2_Limits::get('backoff_seconds'):null]]);
            if(in_array($protocol,['2.2','2.3','2.4','2.5'],true)){$body->error->field=$e->field;$body->error->offset=null;}
            if(in_array($protocol,['2.3','2.4','2.5'],true)&&in_array($action,['complete','validate'],true)&&$e->http===422){$body->error->field=$e->field??'/result/document';$body->error->claim=$e->claim;$body->error->role=$e->role;}
            return ['status'=>$e->http,'headers'=>$headers,'body'=>$body];
        }
    }
    public static function headers(string $protocol='2.2',string $imagePolicy='c2-illustrations/1'): array {return (in_array($protocol,['2.3','2.4','2.5'],true)?['X-CyberDat-Illustrations-Policy'=>$imagePolicy,'X-CyberDat-Image-Max-Bytes'=>(string)CDCA_C2_Image::limit($imagePolicy)]:[])+ ['Content-Type'=>'application/json; charset=utf-8','Cache-Control'=>'no-store','X-Robots-Tag'=>'noindex, nofollow','X-CyberDat-Protocol'=>$protocol];}
}

function cdca_c2_runtime(string $protocol='2.1',string $imagePolicy='c2-illustrations/1'): ?CDCA_C2_Store {
    if(!cdca_stage()){return null;}$config=CDCA_C2_Config::load();if($config===null||!$config->enabled()){return null;}
    $schema=match($protocol){'2.5'=>CDCA_C2_Schema::group(),'2.4'=>CDCA_C2_Schema::story(),'2.3'=>CDCA_C2_Schema::article31(),'2.2'=>CDCA_C2_Schema::article(),default=>new CDCA_C2_Schema()};return new CDCA_C2_Store($config,$schema,new CDCA_C2_Facts($schema->caps()),imagePolicy:$imagePolicy);
}
function cdca_c2_dispatch($request){
    try{
        $protocol=(string)$request->get_header('x-cyberdat-protocol');$store=cdca_c2_runtime($protocol,(string)($request->get_header('x-cyberdat-illustrations-policy')?:'c2-illustrations/1'));CDCA_C2_Error::need($store!==null,'CAPACITY_UNAVAILABLE');
        $path=parse_url($_SERVER['REQUEST_URI']??'',PHP_URL_PATH);$action=basename($request->get_route());$headers=[];
        foreach(['x-cyberdat-worker-id','x-cyberdat-key-id','x-cyberdat-worker-token','content-type','accept','accept-encoding','content-encoding','x-cyberdat-protocol','content-length','transfer-encoding','x-content-sha256','x-c2-image-batch-token','x-cyberdat-illustrations-policy'] as $key){$headers[$key]=(string)$request->get_header($key);}
        // REMOTE_USER must be the FastCGI parameter from Nginx $remote_user, never an HTTP header.
        $transport=['tls'=>is_ssl(),'origin'=>'https://'.($_SERVER['HTTP_HOST']??''),'path'=>$path,'query'=>$_SERVER['QUERY_STRING']??'','method'=>$request->get_method(),'basic_user'=>$_SERVER['REMOTE_USER']??''];
        if(str_starts_with((string)$path,'/wp-json/cyberdat-content/v2/illustrations/')){$out=(new CDCA_C2_Image_API($store))->handle($path,$request->get_method(),$request->get_body(),$headers,$transport);}else{$out=(match($protocol){CDCA_AI_API::PROTOCOL=>new CDCA_AI_API($store),CDCA_TG_API::PROTOCOL=>new CDCA_TG_API($store),default=>new CDCA_C2_API($store)})->handle($action,$request->get_body(),$headers,$transport);}
    }catch(Throwable $e){
        $error=$e instanceof CDCA_C2_Error?$e:new CDCA_C2_Error('CAPACITY_UNAVAILABLE');$protocol=in_array($protocol??'', ['2.1','2.2','2.3','2.4','2.5'],true)?$protocol:'2.2';
        $body=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-error/'.$protocol,'protocol'=>$protocol,'request_id'=>null,'error'=>['code'=>$error->getMessage(),'message'=>$error->safeMessage(),'retryable'=>$error->retryable,'retry_after_seconds'=>$error->retryable?60:null]]);
        if(in_array($protocol,['2.2','2.3','2.4','2.5'],true)){$body->error->field=$e->field;$body->error->offset=null;}

        $out=['status'=>$error->http,'headers'=>CDCA_C2_API::headers($protocol)+($error->retryable?['Retry-After'=>(string)CDCA_C2_Limits::get('backoff_seconds')]:[]),'body'=>$body];
    }
    return new WP_REST_Response($out['body'],$out['status'],$out['headers']);
}
function cdca_c2_routes(): void {
    foreach(['prepare','commit','status'] as $action){register_rest_route('cyberdat-content/v2','/illustrations/'.$action,['methods'=>'POST','permission_callback'=>'__return_true','callback'=>'cdca_c2_dispatch']);}
    register_rest_route('cyberdat-content/v2','/illustrations/blob/(?P<batch>[a-f0-9-]{36})/(?P<variant>[a-f0-9-]{36})/(?P<rendition>hero|social)',['methods'=>'PUT','permission_callback'=>'__return_true','callback'=>'cdca_c2_dispatch']);
    foreach(['claim','heartbeat','complete','fail','status','validate'] as $action){register_rest_route('cyberdat-content/v2','/'.$action,['methods'=>'POST','permission_callback'=>'__return_true','callback'=>'cdca_c2_dispatch']);}
}
function cdca_c2_pre_dispatch($result,$server,$request){
    if($result!==null){return $result;}
    // Runs after WP's global authentication, before WP parses JSON, for this namespace only.
    if(preg_match('~^/cyberdat-content/v2(?:/|$)~D',$request->get_route())){return cdca_c2_dispatch($request);}return $result;
}
