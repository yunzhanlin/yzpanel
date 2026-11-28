<?php
// Fixture for an isolated Debian P0 acceptance site.
declare(strict_types=1);

$cli = PHP_SAPI === 'cli';
if (!$cli) {
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
}

try {
    $dir = __DIR__ . '/../private/';
    $fixture = json_decode(file_get_contents($dir . '.p0-runtime-matrix.json'), true, 8, JSON_THROW_ON_ERROR);
    if (!$cli && (!in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)
        || !hash_equals($fixture['key'], $_SERVER['HTTP_X_PANEL_P0_KEY'] ?? ''))) {
        http_response_code(404);
        exit(1);
    }
    $index = $cli ? ($argv[1] ?? '') : ($_GET['server'] ?? '');
    $trace = $cli ? ($argv[2] ?? '') : ($_SERVER['HTTP_X_PANEL_P0_TRACE'] ?? '');
    if (!is_string($index) || !in_array($index, ['0', '1'], true)
        || !preg_match('/\\A[0-9a-f]{32}\\z/', $trace)) {
        http_response_code(400);
        exit(1);
    }
    $hit = $trace . "\n";
    if (file_put_contents($dir . '.p0-runtime-matrix-hits', $hit, FILE_APPEND | LOCK_EX) !== strlen($hit)) {
        throw new RuntimeException('probe hit was not recorded');
    }
    $account = $fixture['mysql'][(int)$index];
    $pdo = new PDO(
        'mysql:host=127.0.0.1;port=' . $account['port'] . ';dbname=' . $account['database'] . ';charset=utf8mb4',
        $account['user'],
        $account['password'],
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_STRINGIFY_FETCHES => false],
    );
    $systemDenied = false;
    try {
        $pdo->query('SELECT User FROM mysql.user');
    } catch (PDOException $error) {
        $systemDenied = in_array((int)($error->errorInfo[1] ?? 0), [1044, 1142], true);
    }
    $writeDenied = false;
    try {
        // MySQL checks INSERT privilege even when the SELECT supplies no rows.
        $pdo->exec("INSERT INTO probe (id,note) SELECT 0,'p0 permission check' WHERE FALSE");
    } catch (PDOException $error) {
        $writeDenied = in_array((int)($error->errorInfo[1] ?? 0), [1044, 1142], true);
    }
    echo json_encode([
        'trace' => $trace,
        'php' => PHP_VERSION,
        'sapi' => PHP_SAPI,
        'uid' => posix_geteuid(),
        'mysql' => $pdo->query('SELECT VERSION()')->fetchColumn(),
        'rows' => $pdo->query('SELECT id,note FROM probe ORDER BY id')->fetchAll(PDO::FETCH_ASSOC),
        'system_denied' => $systemDenied,
        'write_denied' => $writeDenied,
    ], JSON_THROW_ON_ERROR), "\n";
} catch (Throwable $error) {
    http_response_code(503);
    echo '{"error":"matrix probe failed"}', "\n";
    exit(1);
}
