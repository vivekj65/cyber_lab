<?php
// Prevent direct access to connections
if (session_status() == PHP_SESSION_NONE) {
    session_start();
}

$db_host = 'localhost';
$db_user = 'root';
$db_pass = '';
$db_name = 'cyber_lab';

// Initialize connection
$conn = @mysqli_connect($db_host, $db_user, $db_pass);

if (!$conn) {
    die("<div style='color: #ef4444; background: #1e1b4b; padding: 20px; border: 1px solid #ef4444; border-radius: 8px; font-family: sans-serif; margin: 20px;'>
        <h3>Database Connection Error</h3>
        <p>Could not connect to MySQL server. Please make sure MySQL is running in XAMPP.</p>
        <p>Error: " . mysqli_connect_error() . "</p>
    </div>");
}

// Check database existence
$db_selected = @mysqli_select_db($conn, $db_name);

// Set default security level in session if not set
if (!isset($_SESSION['security_level'])) {
    $_SESSION['security_level'] = 'low';
}

// Enforce login access constraints
$current_script = basename($_SERVER['SCRIPT_NAME']);
if (!isset($_SESSION['authenticated']) || $_SESSION['authenticated'] !== true) {
    if ($current_script !== 'login.php' && $current_script !== 'setup.php') {
        header("Location: /Cyber/login.php");
        exit;
    }
}

function getSecurityLevel() {
    return isset($_SESSION['security_level']) ? $_SESSION['security_level'] : 'low';
}
?>
