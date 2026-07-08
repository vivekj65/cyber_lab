<?php
require_once('../../db_connect.php');

// Define default active user if session doesn't have one
if (!isset($_SESSION['username'])) {
    $_SESSION['username'] = 'admin';
}

$username = $_SESSION['username'];
$html = '';
$message = '';
$error = '';

$level = getSecurityLevel();

// Generate tokens for High and Impossible levels if not exists
if (!isset($_SESSION['csrf_token_high'])) {
    // High level uses a weak token: md5 of session id
    $_SESSION['csrf_token_high'] = md5(session_id());
}
if (!isset($_SESSION['csrf_token_impossible'])) {
    // Impossible level uses cryptographically secure random bytes
    $_SESSION['csrf_token_impossible'] = bin2hex(random_bytes(32));
}

if (isset($_GET['Change'])) {
    $pass_new = $_GET['password_new'];
    $pass_conf = $_GET['password_conf'];
    
    if ($pass_new !== $pass_conf) {
        $error = "Passwords do not match!";
    } else {
        $pass_new_md5 = md5($pass_new);
        
        if ($level == 'low') {
            // Low: Direct update without validation
            $query = "UPDATE users SET password = '$pass_new_md5' WHERE user = '$username';";
            if (mysqli_query($conn, $query)) {
                $message = "Password successfully changed to: " . htmlspecialchars($pass_new);
            } else {
                $error = "Database error: " . mysqli_error($conn);
            }
        } 
        elseif ($level == 'medium') {
            // Medium: Checks HTTP_REFERER header
            if (isset($_SERVER['HTTP_REFERER']) && stripos($_SERVER['HTTP_REFERER'], $_SERVER['HTTP_HOST']) !== false) {
                $query = "UPDATE users SET password = '$pass_new_md5' WHERE user = '$username';";
                if (mysqli_query($conn, $query)) {
                    $message = "Password successfully changed to: " . htmlspecialchars($pass_new);
                } else {
                    $error = "Database error: " . mysqli_error($conn);
                }
            } else {
                $error = "Security Access Denied: Referrer header validation failed.";
            }
        } 
        elseif ($level == 'high') {
            // High: Checks CSRF token, but the token is vulnerable (static md5 of session_id)
            // or easily grabbed via XSS/predictable
            if (isset($_GET['user_token']) && $_GET['user_token'] === $_SESSION['csrf_token_high']) {
                $query = "UPDATE users SET password = '$pass_new_md5' WHERE user = '$username';";
                if (mysqli_query($conn, $query)) {
                    $message = "Password successfully changed to: " . htmlspecialchars($pass_new);
                } else {
                    $error = "Database error: " . mysqli_error($conn);
                }
            } else {
                $error = "Security Access Denied: CSRF Token is invalid or missing.";
            }
        } 
        elseif ($level == 'impossible') {
            // Impossible: Requires validation token AND verification of user's current password
            if (!isset($_GET['password_current'])) {
                $error = "You must provide your current password.";
            } elseif (!isset($_GET['user_token']) || $_GET['user_token'] !== $_SESSION['csrf_token_impossible']) {
                $error = "Security Access Denied: CSRF Token mismatch.";
            } else {
                $pass_curr = $_GET['password_current'];
                $pass_curr_md5 = md5($pass_curr);
                
                // Verify current password against database
                $check_query = "SELECT password FROM users WHERE user = '$username';";
                $result = mysqli_query($conn, $check_query);
                $row = mysqli_fetch_assoc($result);
                
                if ($row && $row['password'] === $pass_curr_md5) {
                    $query = "UPDATE users SET password = '$pass_new_md5' WHERE user = '$username';";
                    if (mysqli_query($conn, $query)) {
                        $message = "Password successfully changed!";
                        // Regenerate token to prevent replay
                        $_SESSION['csrf_token_impossible'] = bin2hex(random_bytes(32));
                    } else {
                        $error = "Database error: " . mysqli_error($conn);
                    }
                } else {
                    $error = "Verification failed: Current password is incorrect.";
                }
            }
        }
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>CSRF Password Change Challenge</h2>
    <p>Change the password for the active user account: <strong><?php echo htmlspecialchars($username); ?></strong>. Analyze how third-party origins might exploit this request.</p>

    <?php if ($message): ?>
        <div class="cyber-alert alert-success">
            <strong>Success:</strong> <?php echo $message; ?>
        </div>
    <?php endif; ?>

    <?php if ($error): ?>
        <div class="cyber-alert alert-error">
            <strong>Error:</strong> <?php echo $error; ?>
        </div>
    <?php endif; ?>

    <form method="GET" action="" style="margin: 25px 0;">
        <?php if ($level == 'impossible'): ?>
            <div class="form-group">
                <label for="password_current">Current Password:</label>
                <input type="password" id="password_current" name="password_current" class="form-control" required autocomplete="off">
            </div>
        <?php endif; ?>
        
        <div class="form-group">
            <label for="password_new">New Password:</label>
            <input type="password" id="password_new" name="password_new" class="form-control" required autocomplete="off">
        </div>
        
        <div class="form-group">
            <label for="password_conf">Confirm New Password:</label>
            <input type="password" id="password_conf" name="password_conf" class="form-control" required autocomplete="off">
        </div>

        <?php if ($level == 'high'): ?>
            <input type="hidden" name="user_token" value="<?php echo $_SESSION['csrf_token_high']; ?>">
        <?php elseif ($level == 'impossible'): ?>
            <input type="hidden" name="user_token" value="<?php echo $_SESSION['csrf_token_impossible']; ?>">
        <?php endif; ?>

        <button type="submit" name="Change" value="Change" class="btn-cyber">Change Password</button>
    </form>
</div>

<div class="cyber-card">
    <div class="tab-container">
        <div class="tabs">
            <button class="tab-btn active" data-tab="tab-hint">Hint / Instructions</button>
            <button class="tab-btn" data-tab="tab-code-low">Low Code</button>
            <button class="tab-btn" data-tab="tab-code-med">Medium Code</button>
            <button class="tab-btn" data-tab="tab-code-imp">Impossible Code</button>
            <button class="tab-btn" data-tab="tab-code-compare">Compare All</button>
        </div>

        <div id="tab-hint" class="tab-pane active">
            <h3>CSRF Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> There are no session validation tokens or referrer validation checks. An attacker can construct a simple image source or hidden iframe targeting `http://localhost/Cyber/vulnerabilities/csrf/index.php?password_new=hacked&password_conf=hacked&Change=Change` to execute the change.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Validates `HTTP_REFERER`. However, it checks if the server's domain exists *anywhere* in the referrer string. Host an exploit file on a domain containing the name, e.g. `attacker.com/localhost/payload.html`.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Uses a CSRF token checking system. However, the token is weak and statically generated by taking the MD5 hash of the session ID (`user_token = md5(session_id)`). This can be stolen via XSS, or guessed if session ID patterns are exposed.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Protects the user state changes using anti-replay crypto-random tokens (regenerated after each state update) AND mandates entering the account's current password.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// CSRF - Low Security Level</span>
$pass_new = $_GET['password_new'];
$query = "UPDATE users SET password = '" . md5($pass_new) . "' WHERE user = '" . $username . "';";
$result = mysqli_query($conn, $query);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// CSRF - Medium Security Level</span>
// Checks if referrer matches host, but check is weak (substring search)
if (stripos($_SERVER['HTTP_REFERER'], $_SERVER['HTTP_HOST']) !== false) {
    $query = "UPDATE users SET password = '" . md5($pass_new) . "' WHERE user = '" . $username . "';";
    mysqli_query($conn, $query);
}
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// CSRF - High Security Level</span>
// Utilizes weak md5(session_id()) token, bypassable via XSS dump
if (isset($_GET['user_token']) && $_GET['user_token'] === $_SESSION['csrf_token_high']) {
    $query = "UPDATE users SET password = '" . md5($pass_new) . "' WHERE user = '" . $username . "';";
    mysqli_query($conn, $query);
}
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// CSRF - Impossible Security Level</span>
// Mandates checking token AND re-inputting current password
if ($_GET['user_token'] === $_SESSION['csrf_token_impossible']) {
    // Verification step...
    if ($db_row['password'] === md5($pass_curr)) {
        // Perform secure change
    }
}
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// CSRF - Low Level</span>
$pass_new = $_GET['password_new'];
$query = "UPDATE users SET password = '" . md5($pass_new) . "' WHERE user = ...;";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// CSRF - Medium Level</span>
if (stripos($_SERVER['HTTP_REFERER'], $_SERVER['HTTP_HOST']) !== false) {
    $query = "UPDATE users SET password = ...";
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// CSRF - High Level</span>
if ($_GET['user_token'] === $_SESSION['csrf_token_high']) {
    $query = "UPDATE users SET password = ...";
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// CSRF - Impossible Level</span>
if ($_GET['user_token'] === $_SESSION['csrf_token_impossible']) {
    if ($db_row['password'] === md5($pass_curr)) { ... }
}
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
