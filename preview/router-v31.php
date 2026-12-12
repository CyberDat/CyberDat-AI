<?php
/** Router used ONLY by the isolated php -S UI tests, no WordPress/staging auth shortcut. */
if(PHP_SAPI!=='cli-server'){http_response_code(404);exit;}
$path=parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH);
if($path==='/wp-admin/admin-post.php'&&($_GET['action']??'')==='c2_fixture_image'){require __DIR__.'/image-v31.php';return true;}
return false;
