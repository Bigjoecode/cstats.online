<?php

$passwordHash = getenv('SYNC_ADMIN_PASSWORD_HASH');
if ($passwordHash === false || $passwordHash === '') {
    $configFile = __DIR__ . '/admin-config.php';
    if (file_exists($configFile)) {
        require_once $configFile;
        $passwordHash = SYNC_ADMIN_PASSWORD_HASH;
    }

}

$submissionsFile = getenv('SYNC_SUBMISSIONS_FILE');
if ($submissionsFile === false || $submissionsFile === '') {
    $submissionsFile = __DIR__ . '/data/submissions.jsonl';
}
define('SYNC_SUBMISSIONS_FILE', $submissionsFile);

$error = '';
$records = [];
$readError = '';
$secureCookie = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

function cookieOptions(int $expires): array
{
    global $secureCookie;
    return [
        'expires' => $expires,
        'path' => '/',
        'secure' => $secureCookie,
        'httponly' => true,
        'samesite' => 'Strict',
    ];
}

function authSignature(string $passwordHash): string
{
    return hash_hmac('sha256', 'sync-admin-authenticated', $passwordHash);
}

$csrfToken = $_COOKIE['sync_admin_csrf'] ?? '';
if (
    !is_string($csrfToken)
    || !preg_match('/^[a-f0-9]{64}$/', $csrfToken)
) {
    $csrfToken = bin2hex(random_bytes(32));
    setcookie('sync_admin_csrf', $csrfToken, cookieOptions(time() + 86400));
}

$authCookie = $_COOKIE['sync_admin_auth'] ?? '';
$authenticated = is_string($passwordHash)
    && $passwordHash !== ''
    && is_string($authCookie)
    && hash_equals(authSignature($passwordHash), $authCookie);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($csrfToken, $token)) {
        $error = 'Invalid request token. Please try again.';
    } elseif (isset($_POST['login'])) {
        $password = $_POST['password'] ?? '';
        if (
            is_string($password)
            && is_string($passwordHash)
            && $passwordHash !== ''
            && password_verify($password, $passwordHash)
        ) {
            setcookie(
                'sync_admin_auth',
                authSignature($passwordHash),
                cookieOptions(time() + 43200)
            );
            $authenticated = true;
        } else {
            $error = 'Incorrect password.';
        }
    } elseif ($authenticated && isset($_POST['logout'])) {
        setcookie('sync_admin_auth', '', cookieOptions(time() - 3600));
        header('Location: admin.php');
        exit;
    } elseif ($authenticated && isset($_POST['clear'])) {
        if (file_exists(SYNC_SUBMISSIONS_FILE) && !unlink(SYNC_SUBMISSIONS_FILE)) {
            $error = 'Could not clear submissions.';
        }
    }
}

if ($authenticated && file_exists(SYNC_SUBMISSIONS_FILE)) {
    $lines = file(SYNC_SUBMISSIONS_FILE, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        $readError = 'Could not read submissions.';
    } else {
        foreach ($lines as $line) {
            $record = json_decode($line, true);
            if (!is_array($record)) {
                $readError = 'One or more submission records are invalid.';
                continue;
            }
            $records[] = $record;
        }
        $records = array_reverse($records);
    }
}

function escapeHtml($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Sync Admin Dashboard</title>
    <style>
        :root { color-scheme: light; font-family: Arial, sans-serif; }
        body { margin: 0; background: #f4f6f8; color: #17202a; }
        main { max-width: 1100px; margin: 40px auto; padding: 0 20px; }
        .panel { background: #fff; border-radius: 10px; padding: 24px; box-shadow: 0 2px 12px rgba(0,0,0,.08); }
        h1 { margin-top: 0; }
        form { margin: 0; }
        input[type="password"], button { padding: 10px 12px; font-size: 16px; }
        button { cursor: pointer; border: 0; border-radius: 6px; background: #2962ff; color: #fff; }
        .danger { background: #c62828; }
        .toolbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 20px; }
        .error { color: #b71c1c; margin-bottom: 16px; }
        table { width: 100%; border-collapse: collapse; }
        th, td { text-align: left; vertical-align: top; border-bottom: 1px solid #dde3ea; padding: 12px; }
        th { background: #eef2f7; }
        .data { white-space: pre-wrap; word-break: break-word; }
        .empty { padding: 30px 0; color: #59636e; }
        @media (max-width: 700px) {
            table, tbody, tr, td { display: block; }
            thead { display: none; }
            tr { border: 1px solid #dde3ea; margin-bottom: 12px; }
            td::before { content: attr(data-label); display: block; font-weight: bold; margin-bottom: 6px; }
        }
    </style>
</head>
<body>
<main>
<?php if (!$authenticated): ?>
    <section class="panel">
        <h1>Sync Admin Login</h1>
        <?php if ($error !== ''): ?>
            <p class="error"><?= escapeHtml($error) ?></p>
        <?php endif; ?>
        <form method="post">
            <input type="hidden" name="csrf_token" value="<?= escapeHtml($csrfToken) ?>">
            <label for="password">Password</label><br><br>
            <input id="password" name="password" type="password" autocomplete="current-password" required>
            <button type="submit" name="login" value="1">Log in</button>
        </form>
    </section>
<?php else: ?>
    <section class="panel">
        <div class="toolbar">
            <h1>Sync Submissions</h1>
            <form method="post">
                <input type="hidden" name="csrf_token" value="<?= escapeHtml($csrfToken) ?>">
                <button type="submit" name="logout" value="1">Log out</button>
            </form>
        </div>

        <?php if ($error !== ''): ?>
            <p class="error"><?= escapeHtml($error) ?></p>
        <?php endif; ?>
        <?php if ($readError !== ''): ?>
            <p class="error"><?= escapeHtml($readError) ?></p>
        <?php endif; ?>

        <form method="post" onsubmit="return confirm('Clear all submissions?');">
            <input type="hidden" name="csrf_token" value="<?= escapeHtml($csrfToken) ?>">
            <button class="danger" type="submit" name="clear" value="1">Clear all submissions</button>
        </form>

        <?php if ($records === []): ?>
            <p class="empty">No submissions yet.</p>
        <?php else: ?>
            <table>
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Wallet</th>
                        <th>Type</th>
                        <th>Submitted data</th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ($records as $record): ?>
                    <tr>
                        <td data-label="Time"><?= escapeHtml($record['created_at'] ?? '') ?></td>
                        <td data-label="Wallet"><?= escapeHtml($record['wallet'] ?? '') ?></td>
                        <td data-label="Type"><?= escapeHtml($record['type'] ?? '') ?></td>
                        <td data-label="Submitted data" class="data"><?php
                            $data = $record['data'] ?? [];
                            foreach ($data as $key => $value) {
                                if ($key === 'wallet') {
                                    continue;
                                }
                                echo escapeHtml($key . ': ' . $value) . "\n";
                            }
                        ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </section>
<?php endif; ?>
</main>
</body>
</html>
