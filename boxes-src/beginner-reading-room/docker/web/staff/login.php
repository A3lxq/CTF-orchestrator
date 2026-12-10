<?php
session_start();
require_once '/opt/generate_flags.php';
$secret = getenv('CTF_SECRET');
$db = new PDO('sqlite:/var/www/html/data/library.db');
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $u = $_POST['username'] ?? '';
    $p = $_POST['password'] ?? '';

    // INTENTIONALLY VULNERABLE: raw string-built query, no parameter
    // binding. Two separate flaws live here on purpose:
    //  1. 'librarian' / 'librarian123' are real, working default creds
    //     (flag2 -- no injection needed, just weak/guessable creds).
    //  2. The query itself is injectable, and there is NO legitimate
    //     admin credential anywhere a player can find -- the only way
    //     to authenticate as 'admin' (id=1, checked server-side by
    //     panel.php, not just a client-trusted cookie) is a real SQL
    //     injection auth bypass (flag5).
    $query = "SELECT * FROM staff WHERE username = '$u' AND password = '$p' LIMIT 1";
    $row = null;
    try {
        $stmt = $db->query($query);
        $row = $stmt ? $stmt->fetch(PDO::FETCH_ASSOC) : null;
    } catch (Exception $e) {
        $error = "Database error.";
    }

    if ($row) {
        $_SESSION['db_username'] = $row['username'];   // server-side, tamper-resistant
        setcookie('role', $row['username'] === 'admin' ? 'admin' : 'staff', 0, '/');
        header('Location: dashboard.php');
        exit;
    } else {
        $error = 'Invalid credentials.';
    }
}
?>
<!DOCTYPE html>
<html>
<head><title>Staff Login</title><link rel="stylesheet" href="/style.css"></head>
<body class="staff-area">
<header class="site-header"><div class="header-inner">
  <span class="brand">Halcyon Dynamics</span>
  <span class="tag">Reading Room &mdash; Staff</span>
</div></header>
<main>
<h2>Halcyon Reading Room — Staff Login</h2>
<?php if ($error): ?><p class="error-text"><?= htmlspecialchars($error) ?></p><?php endif; ?>
<form method="post" class="staff-login-form">
  <label>Username<br><input type="text" name="username"></label>
  <label>Password<br><input type="password" name="password"></label>
  <button type="submit">Log in</button>
</form>
</main>
</body>
</html>
