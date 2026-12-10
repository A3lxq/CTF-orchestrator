<?php require_once '/opt/generate_flags.php'; $secret = getenv('CTF_SECRET'); ?>
<!-- Halcyon Reading Room internal catalogue -- migrated from the old
     intranet in a hurry. -- flag_for($secret,1) below, left in by
     whoever copy-pasted this template. -->
<!-- <?= flag_for($secret, 1) ?> -->
<!DOCTYPE html>
<html>
<head><title>Halcyon Reading Room</title><link rel="stylesheet" href="/style.css"></head>
<body class="reading-room">
<header class="site-header"><div class="header-inner">
  <span class="brand">Halcyon Dynamics</span>
  <span class="tag">Reading Room &mdash; Internal Catalogue</span>
</div></header>
<main>
<h1 class="catalog-heading">Halcyon <span class="accent">Reading Room</span></h1>
<p class="meta">Internal catalogue and lending desk, migrated from the old intranet.</p>
<div class="card">
<p>Staff: use the <a href="staff/login.php">staff login</a>.<br>
Everyone else, browse the <a href="catalog/search.php">catalog search</a>.</p>
</div>
</main>
</body>
</html>
