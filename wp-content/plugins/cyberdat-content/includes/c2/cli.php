<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/auto-trace.php';

/** Explicit operator-only commands. Merely loading the plugin runs none of them. */
final class CDCA_C2_CLI {
    private function authorize(): void {CDCA_C2_Error::need(defined('WP_CLI')&&WP_CLI&&cdca_stage()&&current_user_can('manage_options'),'WORKER_FORBIDDEN');}
    private function store(string $protocol='2.1'): CDCA_C2_Store {$this->authorize();$c=CDCA_C2_Config::load();CDCA_C2_Error::need($c!==null,'CAPACITY_UNAVAILABLE');$schema=match($protocol){'2.5'=>CDCA_C2_Schema::group(),'2.4'=>CDCA_C2_Schema::story(),'2.3'=>CDCA_C2_Schema::article31(),'2.2'=>CDCA_C2_Schema::article(),default=>new CDCA_C2_Schema()};return new CDCA_C2_Store($c,$schema,new CDCA_C2_Facts($schema->caps()));}
    /** Additive auto-import tables only; default OFF, no selection, HTTP or queue changes. */
    public function auto_install(): void {
        $s=$this->store('2.4');require_once ABSPATH.'wp-admin/includes/upgrade.php';
        foreach(CDCA_C2_Auto_Import::schemas($s->p,$s->db->get_charset_collate()) as $ddl){dbDelta($ddl);}
        $s->query($s->db->prepare("INSERT IGNORE INTO {$s->p}c2_import_control(id,enabled,daily_limit,summary_time,revision,updated) VALUES(1,0,6,'08:00',1,%d)",$s->now()));
        WP_CLI::success('C2 auto-import metadata ready; existing configuration preserved, default OFF.');
    }
    /** @synopsis <inspect|assess|dry-run|tick|summary|enable|disable|retry-enrichment> [--daily-limit=<n>] [--summary-time=<HH:MM>] [--research=<id>] [--reason=<text>] [--investigations] */
    public function auto($args,$options): void {
        $autoExit=0;try{CDCA_C2_Auto_Trace::context(null,null,'bootstrap');
        $s=$this->store('2.4');$a=new CDCA_C2_Auto_Import($s);$action=$args[0]??'inspect';
        if(in_array($action,['enable','disable'],true)){$c=$a->control();$result=$a->configure($action==='enable',(int)($options['daily-limit']??$c['daily_limit']),$options['summary-time']??$c['summary_time'],(int)$c['revision'],'user:'.get_current_user_id());}
        elseif($action==='retry-enrichment'){CDCA_C2_Auto_Error::need(preg_match('/^[1-9][0-9]{0,15}$/D',$options['research']??'')===1,'INVALID_SCHEMA');$result=$a->resetEnrichment((int)$options['research'],$options['reason']??'','user:'.get_current_user_id());}
        elseif($action==='assess'&&isset($options['investigations'])){$result=$a->lock(fn()=>(new CDCA_C2_Investigation_Import($this->store('2.5')))->tick(true));}
        elseif($action==='assess'){require_once __DIR__.'/auto-assess.php';$result=$a->lock(fn()=>CDCA_C2_Auto_Assess::run($a,(int)($options['research']??0)));}
        elseif($action==='inspect'){$result=['control'=>$a->control(),'remaining'=>$a->remaining()];}
        elseif(in_array($action,['tick','dry-run'],true)){/* articles the owner wants written again come first */$sources=[];$rewritten=$action==='tick'?$a->lock(function()use($a,$s,&$sources){$sources=CDCA_C2_Source_Queue::sweep($s);return CDCA_C2_Rewrite::collect($a);}):[];$result=$a->tick($action==='dry-run');if($sources){$result['sources']=$sources;}if($rewritten){$result['rewritten']=$rewritten;}if($action==='tick'&&class_exists('CDCA_C2_Investigation_Import',false)){$result['investigations']=$a->lock(fn()=>(new CDCA_C2_Investigation_Import($this->store('2.5')))->tick());}}
        elseif($action==='summary'){$result=$a->summary();}else{throw new CDCA_C2_Error('INVALID_SCHEMA');}
        // Machine-readable command output must survive the service's global --quiet flag.
        echo json_encode($result,JSON_UNESCAPED_SLASHES),"\n";
        if(!empty($result['system_errors'])){$autoExit=1;}
        }catch(CDCA_C2_Auto_Busy $busy){echo json_encode(['enabled'=>true,'created'=>[],'busy'=>true,'system_errors'=>[]]),"\n";}catch(Throwable $error){echo json_encode(['enabled'=>true,'created'=>[],'system_errors'=>[CDCA_C2_Auto_Trace::error($error)]],JSON_UNESCAPED_SLASHES),"\n";$autoExit=1;}if($autoExit){WP_CLI::halt($autoExit);}
    }
    /**
     * The button "Написать заново" for a list of jobs. A changed source is collected by the next cycle of the automatic import.
     * @synopsis <id>... [--dry-run] [--reason=<facts|unclear|boring|headline|repeat|other>] [--words=<text>]
     */
    public function rewrite($args,$options): void {
        $this->authorize();$s=new CDCA_Store();$dry=isset($options['dry-run']);$out=[];$bad=false;$ids=array_values(array_unique($args));if(!$ids||count($ids)>50||array_filter($ids,static fn($v)=>preg_match('/^[1-9]\d{0,9}$/D',$v)!==1)){WP_CLI::error('Нужны номера статей, не больше 50.');}
        foreach($ids as $id){$id=(int)$id;$do='no';$code='';try{$j=$s->read($id);if($dry){['do'=>$do,'code'=>$code]=CDCA_C2_Rewrite::look($s,$id);if($do==='collect'&&(CDCA_C2_Rewrite::asked($s,$j)['state']??'')==='waiting'){$do='no';$code='rewrite_waiting';}}else{$do=CDCA_C2_Rewrite::press($s,$id,(int)$j['revision'],'user:'.get_current_user_id(),[$options['reason']??'other',$options['words']??'']);}}
            catch(Throwable $e){$do='no';$code=$e->getMessage()==='job_missing'?'job_missing':($e instanceof CDCA_Error||$e instanceof CDCA_C2_Error?$e->getMessage():'REWRITE_SYSTEM');}
            $bad=$bad||$do==='no';$out[]=['id'=>$id,'status'=>$code==='job_missing'?null:$s->read($id)['status'],'result'=>$do,'text'=>$code==='job_missing'?'Такого задания нет.':($do==='queue'?($dry?'Встанет в очередь сразу, источник прежний.':'В очереди, воркер напишет следующую версию.'):($do==='collect'?($dry?'Источник изменился: материал соберёт ближайший цикл автоимпорта.':'Запрос принят: материал соберёт ближайший цикл автоимпорта.'):CDCA_C2_Rewrite::message($code)))];}
        echo json_encode(['dry_run'=>$dry,'jobs'=>$out],JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE|JSON_PRETTY_PRINT),"\n";if($bad){WP_CLI::halt(1);}
    }
    /** Run as the staging service UID; installation also repeats under real FastCGI route INI. */
    public function imagehealth(): void {
        $this->authorize();try{echo json_encode(CDCA_C2_Image_Health::check()),"\n";}
        catch(Throwable $e){WP_CLI::log(json_encode(['status'=>'FAIL','code'=>$e instanceof CDCA_C2_Image_Infrastructure?$e->getMessage():'IMAGE_HEALTH_FAILED']));WP_CLI::halt(1);}
    }
    /** Daily synthetic server-side C2 path; no model, real queue change or WordPress post. */
    public function wake_watch(): void {$this->authorize();require_once __DIR__.'/wake-watch.php';try{WP_CLI::log(json_encode(CDCA_C2_Wake_Watch::tick()));}catch(Throwable $e){CDCA_C2_Guardrails::alert(0,'WAKE_WATCH_FAILURE');WP_CLI::error('Wake liveness storage unavailable.');}}
    public function canary(): void {
        $s=$this->store('2.3');require_once __DIR__.'/canary.php';
        try{$result=CDCA_C2_Canary::run($s->db,$s->config);echo json_encode($result,JSON_UNESCAPED_SLASHES),"\n";}
        catch(Throwable $e){CDCA_C2_Guardrails::alert(0,'CANARY_FAILURE');echo '{"status":"FAIL","code":"CANARY_FAILURE","synthetic":true}',"\n";WP_CLI::halt(1);}
    }
    /** Adds only C2 metadata tables; existing v1 queue must already be installed. */
    public function install(): void {
        $s=$this->store();global $wpdb;require_once ABSPATH.'wp-admin/includes/upgrade.php';
        foreach(['jobs','versions','events','agents'] as $name){CDCA_C2_Error::need($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s',$wpdb->esc_like($s->p.$name)))===$s->p.$name,'CAPACITY_UNAVAILABLE');}
        foreach(CDCA_C2_Store::c2Schemas($s->p,$wpdb->get_charset_collate()) as $sql){dbDelta($sql);}
        $s->query($wpdb->prepare("INSERT IGNORE INTO {$s->p}c2_control(id,mode,revision,updated) VALUES(1,'paused',1,%d)",time()));
        WP_CLI::success('Additive C2 metadata ready; existing control preserved, new control paused.');
    }
    /** Set control, without changing a lease or running generation.
     * @synopsis <running|paused|draining>
     */
    public function mode($args): void {$this->store()->operatorMode($args[0]??'');WP_CLI::success('Control updated.');}
    /** Read only a SHA256 verifier from stdin; the actual token is never accepted by this command.
     * @synopsis --worker=<id> --key-id=<uuid>
     */
    public function issue($args,$options): void {$s=$this->store();$line=stream_get_contents(STDIN,66);CDCA_C2_Error::need(is_string($line),'INVALID_SCHEMA');$s->operatorIssue($options['worker']??'',$options['key-id']??'',rtrim($line,"\r\n"),'user:'.get_current_user_id());WP_CLI::success('Verifier registered; no credential printed.');}
    /**
     * Explicit operator grant, never automatic on install.
     * @synopsis --worker=<id> --key-id=<uuid> [--revoke]
     */
    public function imageaccess($args,$options): void {$this->store()->operatorImageScope($options['worker']??'',$options['key-id']??'',!isset($options['revoke']));WP_CLI::success('Image scope updated.');}
    /** @synopsis --worker=<id> [--key-id=<uuid>] */
    public function revoke($args,$options): void {$this->store()->operatorRevoke($options['worker']??'',$options['key-id']??null);WP_CLI::success('Revocation committed.');}
    /** Clear a worker's local-storage block only after the operator has checked its storage.
     * @synopsis --worker=<id>
     */
    public function unblock($args,$options): void {$this->store()->operatorUnblock($options['worker']??'');WP_CLI::success('Operator reviewed worker block.');}
    private function readArtifact(string $path): array {
        $root='/var/lib/cyberdat-staging/content-c2/enrichment/';$resolved=realpath($path);$parent=stat(dirname($path));$st=is_file($path)?stat($path):null;
        CDCA_C2_Error::need($resolved===($path)&&str_starts_with($resolved,$root)&&!is_link($path)&&$st&&$st['uid']===0&&($st['mode']&0077)===0&&$parent['uid']===0&&($parent['mode']&0022)===0&&filesize($path)<=8388608,'INVALID_SCHEMA');
        $data=json_decode(file_get_contents($path),true,32,JSON_THROW_ON_ERROR);CDCA_C2_Error::need(is_array($data),'INVALID_SCHEMA');return $data;
    }
    /** Explicit pre-freeze retrieval only; does not queue, claim, generate or publish.
     * @synopsis --job=<id> --target=<file> --out=<file>
     */
    public function enrich($args,$options): void {
        try{$this->enrichChecked($args,$options);}
        catch(Throwable $e){$error=CDCA_C2_Enrichment::error($e);WP_CLI::log(json_encode(['status'=>$error['retry_after']>0?'retry_pending':'blocked','code'=>$error['reason'],'retry_after'=>$error['retry_after']]));WP_CLI::halt(1);}
    }
    private function enrichChecked($args,$options): void {
        $s=$this->store();$id=(int)($options['job']??0);$job=$s->read($id);CDCA_C2_Error::need(in_array($job['status'],['selected','queued'],true)&&cdca_research_current($job),'INPUT_CHANGED');
        $path=$options['target']??'';CDCA_C2_Error::need(is_file($path)&&!is_link($path)&&filesize($path)<=10000,'INVALID_SCHEMA');$target=json_decode(file_get_contents($path),true,16,JSON_THROW_ON_ERROR);
        $out=$options['out']??'';$root='/var/lib/cyberdat-staging/content-c2/enrichment/';$parent=realpath(dirname($out));$st=$parent?stat($parent):null;
        CDCA_C2_Error::need($parent!==false&&str_starts_with($out,$root)&&$parent===rtrim($root,'/')&&$st['uid']===0&&($st['mode']&0022)===0&&!file_exists($out)&&!is_link($out),'INVALID_SCHEMA');
        $lock='cdca_evidence_'.substr(hash('sha256',$s->p),0,32);CDCA_C2_Error::need((int)$s->db->get_var($s->db->prepare('SELECT GET_LOCK(%s,0)',$lock))===1,'CAPACITY_UNAVAILABLE');
        $research='cdra_'.substr(hash('sha256',DB_NAME.$s->db->prefix.'cdra_'),0,32);$held=false;
        try{
            $held=(int)$s->db->get_var($s->db->prepare('SELECT GET_LOCK(%s,0)',$research))===1;CDCA_C2_Error::need($held,'CAPACITY_UNAVAILABLE');
            $legacy=cdca_job_brief($job);$state=new CDCA_C2_Enrichment_State($parent,$id);
            $outcome=$state->run(hash('sha256',cdca_json([$id,$job['source_hash'],$target])),function($admission)use($id,$job,$legacy,$target,$s,$parent,$out,$options){
                $artifact=($options['protocol']??'')==='2.4'?CDCA_C2_Story_Enrichment::collect($id,$legacy,$target,$s->config,null,$admission):CDCA_C2_Enrichment::collect($id,$legacy,$target,$s->config,null,$admission);$current=$s->read($id);CDCA_C2_Error::need($current['revision']===$job['revision']&&$current['status']===$job['status']&&cdca_research_current($job)&&cdca_hash(cdca_job_brief($job))===cdca_hash($legacy),'INPUT_CHANGED');
                $body=CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($artifact));CDCA_C2_Error::need(disk_free_space($parent)>strlen($body)+67108864,'CAPACITY_UNAVAILABLE');$tmp=$out.'.'.bin2hex(random_bytes(6)).'.tmp';$file=fopen($tmp,'x');CDCA_C2_Error::need($file!==false,'CAPACITY_UNAVAILABLE');chmod($tmp,0600);
                try{CDCA_C2_Error::need(fwrite($file,$body)===strlen($body)&&fflush($file)&&fsync($file),'CAPACITY_UNAVAILABLE');fclose($file);$file=null;CDCA_C2_Error::need(link($tmp,$out),'CAPACITY_UNAVAILABLE');}finally{if(is_resource($file)){fclose($file);}if(is_file($tmp)){unlink($tmp);}}
                return ['artifact'=>['path'=>$out,'sha256'=>hash('sha256',$body)],'errors'=>$artifact['payload']['errors'],'has_sources'=>(bool)$artifact['payload']['sources']];
            });
            $artifact=$this->readArtifact($outcome['artifact']['path']);$codes=[];foreach($artifact['payload']['errors']??[] as $error){$code=$error['reason']??'ENRICHMENT_INTERNAL_ERROR';$codes[]=is_string($code)&&preg_match('/^[A-Z0-9_]{1,64}$/D',$code)?$code:'ENRICHMENT_INTERNAL_ERROR';}
            WP_CLI::log(json_encode(['status'=>$outcome['status']??'complete','codes'=>$codes,'cached'=>$outcome['cached'],'artifact_sha256'=>$outcome['artifact']['sha256']??null]));
        }finally{if($held){$s->db->get_var($s->db->prepare('SELECT RELEASE_LOCK(%s)',$research));}$s->db->get_var($s->db->prepare('SELECT RELEASE_LOCK(%s)',$lock));}
    }
    /** Freeze current sufficiently scoped evidence; annotations are source-bound CP spans, not invented aliases.
     * @synopsis --job=<id> --scope=<file> --annotations=<file> [--bulletin-artifact=<file>] [--protocol=<2.1|2.2|2.3>] [--article-plan=<file>]
     */
    public function freeze($args,$options): void {
        $protocol=$options['protocol']??'2.1';CDCA_C2_Error::need(in_array($protocol,['2.1','2.2','2.3','2.4','2.5'],true),'UNSUPPORTED_PROTOCOL');$s=$this->store($protocol);$id=(int)($options['job']??0);$path=$options['annotations']??'';
        CDCA_C2_Error::need(is_file($path)&&!is_link($path)&&filesize($path)<=200000,'INVALID_SCHEMA');$annotations=json_decode(file_get_contents($path),true,32,JSON_THROW_ON_ERROR);CDCA_C2_Error::need(is_array($annotations)&&array_is_list($annotations),'INVALID_SCHEMA');
        $scopePath=$options['scope']??'';CDCA_C2_Error::need(is_file($scopePath)&&!is_link($scopePath)&&filesize($scopePath)<=200000,'INVALID_SCHEMA');$plan=json_decode(file_get_contents($scopePath),true,32,JSON_THROW_ON_ERROR);$plan['annotations']=$annotations;
        try{$s->tx(function()use($s,$id,$plan,$options){
            $j=$s->read($id,true);CDCA_C2_Error::need(cdca_research_current($j),'INPUT_CHANGED');$original=cdca_job_brief($j);$legacy=$original;
            if(isset($options['bulletin-artifact'])){$artifact=$this->readArtifact($options['bulletin-artifact']);$legacy=CDCA_C2_Enrichment::attach($legacy,$artifact,$id,$s->config);CDCA_C2_Error::need($artifact['payload']['target']===$plan['target'],'INPUT_CHANGED');}
            $prepared=CDCA_C2_Scope::prepare($legacy,$plan);if(in_array($s->schema->protocol(),['2.2','2.3','2.4','2.5'],true)){$path=$options['article-plan']??'';CDCA_C2_Error::need(is_file($path)&&!is_link($path)&&filesize($path)<=200000,'FORMAT_GATE');$prepared[in_array($s->schema->protocol(),['2.3','2.4','2.5'],true)?'c2_plan31':'c2_article_support']=json_decode(file_get_contents($path),true,32,JSON_THROW_ON_ERROR);}$uuid=wp_generate_uuid4();$input=CDCA_C2_Input::build($j,$prepared,$s->config,$s->schema,$s->facts,$uuid,$s->now(),$prepared['c2_scope']['annotations']);
            $s->freeze($id,$input,cdca_hash($original),'user:'.get_current_user_id(),false,['manifest'=>$prepared['c2_scope']['audit'],'original_input_json'=>$prepared['c2_scope']['audit_input_json']]);
            if($s->schema->protocol()==='2.4'&&$j['last_error']==='story_card'){$s->write($id,['last_error'=>'']);}
        });}catch(CDCA_C2_Story_Card $card){CDCA_C2_Story_Input::recordCard($s,$card,'user:'.get_current_user_id());WP_CLI::log(json_encode(['decision'=>'card','reasons'=>$card->admission->reasons,'job_id'=>$card->job,'prose_assignment_frozen'=>false]));return;}
        WP_CLI::success('Immutable snapshot frozen; no claim, generation or source request.');
    }
}
if(defined('WP_CLI')&&WP_CLI&&class_exists('WP_CLI')){WP_CLI::add_command('cyberdat-content c2','CDCA_C2_CLI');}
