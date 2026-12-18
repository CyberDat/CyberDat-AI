<?php
declare(strict_types=1);
define('ABSPATH','/isolated-preview/');define('CDCA_C2_ISOLATED_TEST',true);
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';require $p.'/includes/contracts.php';require $p.'/includes/store.php';require $p.'/includes/c2/error.php';require $p.'/includes/preview.php';
function get_option($name,$default=false){return $name==='cdca_cover_compositor_enabled';}
final class PreviewImagesFixture {public ?string $error=null;function selected(...$args){if($this->error){throw new CDCA_C2_Error($this->error);}return [];}}
final class PreviewCoverFixture {function current(...$args){throw new RuntimeException('COVER_REBUILD_REQUIRED');}}
$GLOBALS['cdca_test_images']=new PreviewImagesFixture();$GLOBALS['cdca_test_covers']=new PreviewCoverFixture();$db=new stdClass();$db->prefix='synthetic_';$s=new CDCA_Store($db);$row=['version'=>2,'document_hash'=>str_repeat('a',64),'document'=>'{"schema":"cyberdat-content-document/5"}'];$checks=[];
function ck($id,$pass){global $checks;$checks[$id]=(bool)$pass;if(!$pass){throw new RuntimeException('FAIL '.$id);}}
try{cdca_preview_assets_preflight($s,18,$row);ck('pending-cover-rejected',false);}catch(CDCA_Error $e){ck('pending-cover-rejected',$e->getMessage()==='preview_cover_pending');ck('pending-cover-has-actionable-message',str_contains(cdca_preview_error_message($e),'Editorial cover')&&str_contains(cdca_preview_error_message($e),'Preview as WordPress draft'));}
$GLOBALS['cdca_test_images']->error='ILLUSTRATION_REQUIRED';cdca_preview_assets_preflight($s,18,$row);ck('legacy-empty-image-preview-still-allowed',true);
$GLOBALS['cdca_test_images']->error='ILLUSTRATION_NOT_READY';try{cdca_preview_assets_preflight($s,18,$row);ck('stale-selection-rejected',false);}catch(CDCA_C2_Error $e){ck('stale-selection-rejected',str_contains(cdca_preview_error_message($e),'последнюю версию'));}
$unknown=new RuntimeException('SYNTHETIC_PRIVATE_TEXT_NEVER_LOG');$message=cdca_preview_error_message($unknown);$log=cdca_preview_error_log($unknown,18,2);ck('no-private-error-text',!str_contains($message,'SYNTHETIC_PRIVATE')&&!str_contains($log,'SYNTHETIC_PRIVATE'));ck('safe-context-is-logged',str_contains($log,'job=18 version=2 code=UNEXPECTED_ERROR'));
ck('known-cover-error-preserved-in-log',str_ends_with(cdca_preview_error_log(new RuntimeException('COVER_REBUILD_REQUIRED'),18,2),'code=COVER_REBUILD_REQUIRED'));
ck('expired-form-message',str_contains(cdca_preview_error_message(new CDCA_Error('preview_nonce')),'срок действия'));
echo json_encode(['pass'=>count($checks),'total'=>count($checks),'checks'=>$checks],JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE),"\n";
