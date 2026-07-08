<?php
session_start();

if (isset($_POST['security_level'])) {
    $level = strtolower($_POST['security_level']);
    if (in_array($level, ['low', 'medium', 'high', 'impossible'])) {
        $_SESSION['security_level'] = $level;
    }
}

$redirect = isset($_POST['redirect_to']) ? $_POST['redirect_to'] : 'index.php';
header("Location: " . $redirect);
exit;
?>
