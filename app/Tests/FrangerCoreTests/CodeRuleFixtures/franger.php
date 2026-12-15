<?php
// ruleid: php-command-injection
system("ping -c 1 " . $_GET["host"]);
// ok: php-command-injection
system("uptime");
// ruleid: php-code-injection
include($_GET["page"] . ".php");
// ruleid: php-unserialize-request
$data = unserialize($_COOKIE["prefs"]);
// ruleid: php-sql-request
$rows = $wpdb->get_results("SELECT * FROM t WHERE id = " . $_GET["id"]);
// ok: php-sql-request
$rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE id = %d", $id));
// ruleid: php-sql-request
mysqli_query($conn, "SELECT * FROM t WHERE name = '" . $_POST["name"] . "'");
// ruleid: php-tls-verify-off
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
// ok: php-tls-verify-off
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
