<?php
// Hardened PHP fixture: should produce no sast-lens findings.

function runSafe(string $input): string {
    $out = [];
    exec(escapeshellarg('/usr/bin/ping') . ' -c 1 ' . escapeshellarg($input), $out);
    return implode("\n", $out);
}

function findSafe(PDO $pdo, string $name): array {
    $stmt = $pdo->prepare("SELECT * FROM users WHERE name = :name");
    $stmt->execute(["name" => $name]);
    return $stmt->fetchAll();
}

function escape(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function render(string $name): void {
    echo escape($name);
}

function loadTemplate(string $name): void {
    $allowed = ['home' => __DIR__ . '/home.php'];
    if (isset($allowed[$name])) {
        include $allowed[$name];
    }
}
