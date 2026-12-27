<?php
/**
 * Plugin Name: CyberDat Threat Analytics
 * Description: Staging-only read adapter and paginated public-field drill-down for Research Agent data.
 * Version: 2.2.0
 * Requires PHP: 8.0
 */
defined('ABSPATH') || exit;
function cdta_staging(){return defined('DB_NAME')&&DB_NAME==='cyberdat_staging'&&wp_get_environment_type()==='staging'&&rtrim(ABSPATH,'/').'/'==='/var/www/cyberdat-staging/public/'&&home_url('/')==='https://staging.cyberdat.eu/'&&function_exists('cyberdat_research_dashboard');}
require_once __DIR__.'/query.php';
function cdta_permission(){return cdta_staging()&&isset($_SERVER['REMOTE_USER'])&&is_string($_SERVER['REMOTE_USER'])&&$_SERVER['REMOTE_USER']!=='';}
function cdta_response($request){
 try{$q=cdta_filters($request->get_params());$response=new WP_REST_Response(cdta_records($q),200);$response->header('Cache-Control','private, no-store');$response->header('X-Robots-Tag','noindex, nofollow');return $response;}
 catch(InvalidArgumentException $e){return new WP_Error('invalid_analytics_query','Invalid analytics filters.',['status'=>400]);}
 catch(UnexpectedValueException $e){return new WP_Error('analytics_updated','Data changed since the chart. Refresh the selection to use current data.',['status'=>409]);}
 catch(Throwable $e){return new WP_Error('analytics_busy','Verified analytics are updating or temporarily unavailable. Retry shortly.',['status'=>503]);}
}
/**
 * The refreshed block of a page that is already open (assets/js/intelligence-live.js of the theme): the theme renders the same
 * template part from the same cached projection. Reads only; the permission is that of /records.
 */
function cdta_live_request($input){
 foreach($input as $key=>$value){cdta_need(in_array($key,['view','revision','ti_source','ti_severity','ti_kind'],true)&&is_string($value)&&strlen($value)<=64);}
 $q=$input+['view'=>'','revision'=>''];cdta_need(in_array($q['view'],['pulse','overview'],true)&&($q['revision']===''||preg_match('/^[a-f0-9]{64}$/D',$q['revision'])));return $q;
}
function cdta_live_response($request){
 try{
  $q=cdta_live_request($request->get_query_params());$d=cyberdat_research_dashboard();$revision=is_array($d)&&function_exists('cyberdat_records_revision')?cyberdat_records_revision($d):'';
  if(!preg_match('/^[a-f0-9]{64}$/D',$revision)){throw new RuntimeException('unavailable');}
  $out=['revision'=>$revision,'generated_at'=>(int)$d['generated_at'],'changed'=>!hash_equals($revision,$q['revision'])];
  if($out['changed']){ob_start();try{get_template_part('template-parts/home/'.($q['view']==='pulse'?'threat-pulse':'threat-dashboard'));}finally{$html=trim((string)ob_get_clean());}
   // The projection may have been rebuilt while the block was rendered: the page then asks again.
   if($html===''||!str_contains($html,'data-live-revision="'.$revision.'"')){throw new RuntimeException('updating');}$out['html']=$html;}
  $response=new WP_REST_Response($out,200);$response->header('Cache-Control','private, no-store');$response->header('X-Robots-Tag','noindex, nofollow');return $response;
 }catch(InvalidArgumentException $e){return new WP_Error('invalid_analytics_query','Invalid analytics filters.',['status'=>400]);}
 catch(Throwable $e){return new WP_Error('analytics_busy','Verified analytics are updating or temporarily unavailable. Retry shortly.',['status'=>503]);}
}
// Late, so that a route of the same name from another plugin stays the one that answers.
add_action('rest_api_init',static function(){if(cdta_staging()&&!isset(rest_get_server()->get_routes()['/cyberdat-analytics/v1/live'])){register_rest_route('cyberdat-analytics/v1','/live',['methods'=>'GET','callback'=>'cdta_live_response','permission_callback'=>'cdta_permission']);}},99);
add_action('rest_api_init',static function(){if(cdta_staging()){register_rest_route('cyberdat-analytics/v1','/records',['methods'=>'GET','callback'=>'cdta_response','permission_callback'=>'cdta_permission']);}});
register_activation_hook(__FILE__,static function(){if(!cdta_staging()){wp_die('Threat Analytics activation is staging-only.');}});
