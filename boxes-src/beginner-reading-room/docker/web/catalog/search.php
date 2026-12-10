<?php
$db = new PDO('sqlite:/var/www/html/data/library.db');
$q = $_GET['q'] ?? '';
$rows = [];
$error = '';

if ($q !== '') {
    // INTENTIONALLY VULNERABLE: raw string-built query, exactly 2
    // selected columns (title, author) -- a UNION-based injection here
    // needs exactly 2 columns too. No prepared statement on purpose.
    $query = "SELECT title, author FROM books WHERE title LIKE '%$q%'";
    try {
        $stmt = $db->query($query);
        $rows = $stmt ? $stmt->fetchAll(PDO::FETCH_ASSOC) : [];
    } catch (Exception $e) {
        $error = 'Query failed: ' . $e->getMessage();
    }
}
?>
<!DOCTYPE html>
<html>
<head><title>Catalog Search</title><link rel="stylesheet" href="/style.css"></head>
<body class="reading-room">
<header class="site-header"><div class="header-inner">
  <span class="brand">Halcyon Dynamics</span>
  <span class="tag">Reading Room &mdash; Catalog Search</span>
</div></header>
<main>
<h2 class="catalog-heading">Catalog Search</h2>
<form method="get" class="search-form">
  <input type="text" name="q" value="<?= htmlspecialchars($q) ?>" placeholder="title contains...">
  <button type="submit">Search</button>
</form>
<?php if ($error): ?><p class="error-text"><?= htmlspecialchars($error) ?></p><?php endif; ?>
<ul>
<?php foreach ($rows as $r): ?>
  <li><?= htmlspecialchars($r['title']) ?> — <?= htmlspecialchars($r['author']) ?></li>
<?php endforeach; ?>
</ul>
</main>
</body>
</html>
