<?php
/** Quota/locking/write budget only; source algorithms and SQL retention stay unchanged. */
defined('ABSPATH') || exit;
function cdra_archive_guard($s,$dir){
 cdra_need(defined('WP_CLI')&&WP_CLI&&PHP_SAPI==='cli'&&cdra_staging(),'archive_cli_only');
 $real=$s->prefix==='stg_cdra_';$client='/opt/cyberdat-tools/recovery-lifecycle/client.php';
 if(!$real){cdra_need(preg_match('/^(?:stg_rt_[a-f0-9]+_cdra_|stg_cdra_(?:test|dtest)_[a-f0-9]+_)$/D',$s->prefix)&&defined('CDRA_ARCHIVE_TEST_CLIENT'),'archive_test_context');$client=CDRA_ARCHIVE_TEST_CLIENT;cdra_need(str_starts_with($client,'/opt/cyberdat-tools/archive-lifecycle-tests-'),'archive_test_client');}
 cdra_need(is_readable($client)&&!is_link($client),'recovery_backend_missing');require_once $client;
 try{return $real?CyberDat_Archive_Guard::production($s->db,$s->prefix,$dir):CyberDat_Archive_Guard::temporary($dir);}catch(Throwable $e){throw new CDRA_Error(preg_match('/^[a-z0-9_]{1,64}$/D',$e->getMessage())?$e->getMessage():'recovery_backend_error');}
}
function cdra_archive_gzwrite($guard,$out,$line){try{return $guard->write($out,$line);}catch(Throwable $e){throw new CDRA_Error(preg_match('/^[a-z0-9_]{1,64}$/D',$e->getMessage())?$e->getMessage():'recovery_write_error');}}
function cdra_archive_complete($guard,$path,$proof){try{$guard->finish($path,$proof);}catch(Throwable $e){throw new CDRA_Error(preg_match('/^[a-z0-9_]{1,64}$/D',$e->getMessage())?$e->getMessage():'recovery_register_error');}}

function cdra_archive_created($guard,$path){try{$guard->created($path);}catch(Throwable $e){throw new CDRA_Error(preg_match('/^[a-z0-9_]{1,64}$/D',$e->getMessage())?$e->getMessage():'recovery_create_error');}}
