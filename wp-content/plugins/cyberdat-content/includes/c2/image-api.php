<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
/** Image transport shares real C2 auth/revocation, never accepts a worker editorial operation. */
final class CDCA_C2_Image_API {
    public function __construct(private CDCA_C2_Store $store,private ?CDCA_C2_Images $images=null,private $notify=null) {}
    public function handle(string $path,string $method,string $raw,array $headers,array $transport): array {
        $id=null;$schema=$this->store->schema;$scopeChecked=false;$images=null;$action=null;
        try{
            CDCA_C2_Error::need(in_array($schema->protocol(),['2.3','2.4','2.5'],true)&&($headers['x-cyberdat-protocol']??'')===$schema->protocol(),'UNSUPPORTED_PROTOCOL');
            CDCA_C2_Error::need(($transport['tls']??false)===true&&($transport['origin']??'')===$this->store->config->origin()&&($transport['query']??'')==='','WORKER_FORBIDDEN');
            CDCA_C2_Error::need(($transport['basic_user']??'')===$this->store->config->basicUser(),'AUTH_REQUIRED');CDCA_C2_Error::need($this->store->config->enabled(),'CAPACITY_UNAVAILABLE');
            $w=$headers['x-cyberdat-worker-id']??'';$k=$headers['x-cyberdat-key-id']??'';$token=$headers['x-cyberdat-worker-token']??'';CDCA_C2_Error::need($w!==''&&$k!==''&&$token!=='','AUTH_REQUIRED');$this->store->chargeAuthenticated($w,$k,$token);
            CDCA_C2_Error::need(($headers['accept']??'')==='application/json'&&($headers['accept-encoding']??'')==='identity'&&in_array($headers['content-encoding']??'',['','identity'],true),'UNSUPPORTED_MEDIA_TYPE');
            $request=null;$base='/wp-json/cyberdat-content/v2/illustrations/';CDCA_C2_Error::need(str_starts_with($path,$base),'WORKER_FORBIDDEN');$action=substr($path,strlen($base));$blob=[];
            if(preg_match('~^blob/([a-f0-9-]{36})/([a-f0-9-]{36})/(hero|social)$~D',$action,$blob)){CDCA_C2_Error::need($method==='PUT','METHOD_NOT_ALLOWED');CDCA_C2_Error::need(strlen($raw)<=CDCA_C2_Image::limit($this->store->imagePolicy),'IMAGE_SIZE');$action='upload';}
            else{CDCA_C2_Error::need(in_array($action,['prepare','commit','status'],true),'WORKER_FORBIDDEN');CDCA_C2_Error::need($method==='POST','METHOD_NOT_ALLOWED');CDCA_C2_Error::need(strlen($raw)<=32768,'REQUEST_TOO_LARGE');CDCA_C2_Error::need(preg_match('~^application/json(?:;\s*charset=utf-8)?$~iD',$headers['content-type']??'')===1,'UNSUPPORTED_MEDIA_TYPE');$request=CDCA_C2_JSON::decode($raw);CDCA_C2_Error::need($request instanceof stdClass,'INVALID_SCHEMA');$id=$request->request_id??null;CDCA_C2_Image::assertInertResult($request,[$token]);if($action==='prepare'){CDCA_C2_Error::need(($request->policy??'')===$this->store->imagePolicy,'UNSUPPORTED_PROTOCOL');}$schema->validate($action==='prepare'?'illustration-prepare.schema.json':'illustration-command.schema.json',$request);}
            $http=200;$answer=$this->store->runAuthenticated($w,$k,$token,function($key)use($w,$k,$action,$blob,$raw,$headers,$request,$schema,&$http,&$scopeChecked,&$images){
                CDCA_C2_Error::need(in_array('illustrations.upload',json_decode($key['scopes'],true),true),'WORKER_FORBIDDEN');$scopeChecked=true;$images=$this->images??CDCA_C2_Images::runtime($this->store);$images->idempotent=false;$images->infrastructureContext=null;$ticket=$headers['x-c2-image-batch-token']??'';
                $out=match($action){'prepare'=>$images->prepare($w,$k,$request),'upload'=>$images->upload($w,$k,$ticket,$blob[1],$blob[2],$blob[3],$raw,$headers),default=>$images->command($action,$w,$k,$ticket,$request)};
                if($action!=='status'){$this->store->imageInfrastructureRecoveredV2($w,$k,$images->infrastructureContext);}
                $http=in_array($action,['prepare','upload'],true)&&!$images->idempotent?201:200;
                $schema->validate(match($action){'prepare'=>'illustration-prepared.schema.json','upload'=>'illustration-receipt.schema.json',default=>'illustration-status.schema.json'},$out);return $out;
            },false);
            // The answer to the worker stands. Its first picture becomes the background; whatever goes wrong there is for the log.
            if($action==='commit'&&function_exists('cdca_images_first')){cdca_images_first($this->store,$request->batch_id,$images);}
            return ['status'=>$http,'headers'=>CDCA_C2_API::headers($this->store->schema->protocol(),$this->store->imagePolicy),'body'=>$answer];
        }catch(Throwable $e){
            $infrastructure=$scopeChecked&&($e instanceof CDCA_C2_Image_Infrastructure||($e instanceof CDCA_C2_Error&&in_array($e->getMessage(),['CAPACITY_UNAVAILABLE','IMAGE_STORAGE_CAPACITY'],true))||(!$e instanceof CDCA_C2_Error&&!$e instanceof CDCA_Error));
            if($infrastructure){
                $reason=$e instanceof CDCA_C2_Image_Infrastructure?$e->getMessage():'IMAGE_STORAGE_UNAVAILABLE';$context=$images?->infrastructureContext;
                try{$this->store->runAuthenticated($w,$k,$token,fn()=>$this->store->imageInfrastructureFailureV2($w,$k,$context,$reason),false);}catch(Throwable $auditFailure){error_log('CyberDat C2: image infrastructure audit unavailable.');}
                $notify=$this->notify??[CDCA_C2_Guardrails::class,'alert'];$notify((int)($context['job_id']??0),$reason);$e=new CDCA_C2_Error('SYSTEM_ERROR','/illustrations');
            }
            if($e instanceof CDCA_Error){$e=new CDCA_C2_Error($e->getMessage()==='worker_rate_limit'?'RATE_LIMITED':'DATABASE_UNAVAILABLE');}if(!$e instanceof CDCA_C2_Error){$e=new CDCA_C2_Error('INTERNAL_ERROR');}$h=CDCA_C2_API::headers($this->store->schema->protocol(),$this->store->imagePolicy);if($e->retryable){$h['Retry-After']='60';}if($e->http===426){$h['X-CyberDat-Supported-Protocols']=$this->store->schema->protocol();$h['X-CyberDat-Supported-Facts-Policies']=$this->store->schema->factsPolicy();}
            return ['status'=>$e->http,'headers'=>$h,'body'=>CDCA_C2_JSON::object(['schema'=>'cyberdat-content-error/'.$this->store->schema->protocol(),'protocol'=>$this->store->schema->protocol(),'request_id'=>$id,'error'=>['code'=>$e->getMessage(),'message'=>$e->safeMessage(),'retryable'=>$e->retryable,'retry_after_seconds'=>$e->retryable?60:null,'field'=>$e->field,'offset'=>null]])];
        }
    }
}
