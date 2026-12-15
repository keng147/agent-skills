<?php
// Пример проблемного PHP-обработчика интеграции Битрикс24 (CRest + cURL)
define('C_REST_WEB_HOOK_URL', 'https://company.bitrix24.ru/rest/1/a1b2c3d4e5f6g7h8/');
define('C_REST_CLIENT_SECRET', 's3cr3tK3y987654321');

if (isset($_REQUEST['AUTH_ID'])) {
    file_put_contents(__DIR__ . '/auth.json', json_encode(['AUTH_ID' => $_REQUEST['AUTH_ID']]));
}

if (isset($_REQUEST['event']) && $_REQUEST['event'] === 'ONCRMLEADADD') {
    $leadIds = [101, 102, 103];
    foreach ($leadIds as $leadId) {
        CRest::call('crm.lead.update', [
            'id' => $leadId,
            'fields' => ['STATUS_ID' => 'IN_PROCESS'],
        ]);
    }
}

function sendRawCurl($url, $payload) {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($payload));
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    $res = curl_exec($ch);
    curl_close($ch);
    return $res;
}
