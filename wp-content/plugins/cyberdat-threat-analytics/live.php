<?php
/** Read existing projection, render existing escaped templates; never ingest or publish. */
defined('ABSPATH') || exit;
function cdta_live_meta(){
 global $wpdb;$p=$wpdb->prefix.'cdra_';
 $row=$wpdb->get_row("SELECT SHA2(payload,256) AS revision,JSON_EXTRACT(payload,'$.generated_at') AS generated_at FROM {$p}state WHERE state_key='dashboard_v1'",ARRAY_A);
 if(!$row||$wpdb->last_error){throw new RuntimeException('projection unavailable');}
 return ['revision'=>$row['revision'],'generated_at'=>(int)$row['generated_at']];
}
function cdta_live_response($request){
 try{
  $q=$request->get_params();if(array_diff(array_keys($q),['view','revision','ti_source','ti_kind','ti_severity'])){throw new InvalidArgumentException();}
  $view=$q['view']??'';$expected=$q['revision']??'';
  if(!in_array($view,['overview','pulse'],true)||!is_string($expected)||($expected!==''&&!preg_match('/^[a-f0-9]{64}$/D',$expected))){throw new InvalidArgumentException();}
  $meta=cdta_live_meta();$out=$meta+['changed'=>!hash_equals($meta['revision'],$expected)];
  if($out['changed']){
   global $wpdb;$lock='cdra_'.substr(hash('sha256',DB_NAME.$wpdb->prefix.'cdra_'),0,32);
   if((int)$wpdb->get_var($wpdb->prepare('SELECT IS_FREE_LOCK(%s)',$lock))!==1){throw new RuntimeException('updating');}
   $previous=$_GET;$filters=cdra_dashboard_filters($q);$_GET=array_merge($_GET,$filters);$level=ob_get_level();ob_start();
   try{get_template_part($view==='pulse'?'template-parts/home/threat-pulse':'template-parts/home/threat-dashboard');$out['html']=ob_get_contents();}
   finally{while(ob_get_level()>$level){ob_end_clean();}$_GET=$previous;}
   if(strlen($out['html'])>2097152||cdta_live_meta()!==$meta){throw new RuntimeException('projection changed');}
  }
  $response=new WP_REST_Response($out,200);$response->header('Cache-Control','private, no-store');$response->header('X-Robots-Tag','noindex, nofollow');return $response;
 }catch(InvalidArgumentException $e){return new WP_Error('invalid_live_query','Invalid live-data query.',['status'=>400]);}
 catch(Throwable $e){return new WP_Error('live_updating','Verified data are updating; the displayed revision is retained.',['status'=>503]);}
}
add_action('rest_api_init',static function(){if(cdta_staging()){register_rest_route('cyberdat-analytics/v1','/live',['methods'=>'GET','callback'=>'cdta_live_response','permission_callback'=>'cdta_permission']);}});
