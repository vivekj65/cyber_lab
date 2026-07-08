<?php
require_once('../../db_connect.php');

$html = '';
$message = '';
$error = '';
$level = getSecurityLevel();
$username = $_SESSION['username'] ?? 'admin';

// Initialize math captcha value in session if not set
if (!isset($_SESSION['captcha_num1']) || !isset($_SESSION['captcha_num2'])) {
    $_SESSION['captcha_num1'] = rand(1, 10);
    $_SESSION['captcha_num2'] = rand(1, 10);
}

$num1 = $_SESSION['captcha_num1'];
$num2 = $_SESSION['captcha_num2'];
$answer = $num1 + $num2;

// Check step submissions
$step = isset($_POST['step']) ? intval($_POST['step']) : 1;

if (isset($_POST['Change'])) {
    $pass_new = $_POST['password_new'];
    $pass_conf = $_POST['password_conf'];
    
    if ($pass_new !== $pass_conf) {
        $error = "Passwords do not match!";
    } else {
        $pass_md5 = md5($pass_new);
        
        if ($level == 'low') {
            // Low: Directly trust POST step=2 without validating captcha!
            if ($step == 2) {
                $query = "UPDATE users SET password = '$pass_md5' WHERE user = '$username';";
                if (mysqli_query($conn, $query)) {
                    $message = "Password successfully changed to: " . htmlspecialchars($pass_new);
                } else {
                    $error = "Database error: " . mysqli_error($conn);
                }
            } else {
                $error = "Bypassed captcha check step failed.";
            }
        } 
        elseif ($level == 'medium') {
            // Medium: Checks parameter passed_captcha=true
            // Attacker can append passed_captcha=true in request to bypass it
            if ($step == 2 && isset($_POST['passed_captcha']) && $_POST['passed_captcha'] === 'true') {
                $query = "UPDATE users SET password = '$pass_md5' WHERE user = '$username';";
                if (mysqli_query($conn, $query)) {
                    $message = "Password successfully changed to: " . htmlspecialchars($pass_new);
                } else {
                    $error = "Database error: " . mysqli_error($conn);
                }
            } else {
                $error = "Captcha check validation parameter was not set.";
            }
        } 
        elseif ($level == 'high') {
            // High: Relies on cookie value "captcha_bypass=1" to confirm captcha passed
            if ($step == 2 && isset($_COOKIE['captcha_bypass']) && $_COOKIE['captcha_bypass'] == '1') {
                $query = "UPDATE users SET password = '$pass_md5' WHERE user = '$username';";
                if (mysqli_query($conn, $query)) {
                    $message = "Password successfully changed to: " . htmlspecialchars($pass_new);
                } else {
                    $error = "Database error: " . mysqli_error($conn);
                }
            } else {
                $error = "Bypassed captcha cookie checks.";
            }
        } 
        elseif ($level == 'impossible') {
            // Impossible: Validate captcha on server dynamically in the same step
            $user_ans = isset($_POST['captcha_ans']) ? intval($_POST['captcha_ans']) : 0;
            
            if ($user_ans !== $answer) {
                $error = "Incorrect CAPTCHA answer. Try again.";
            } else {
                try {
                    $pdo = new PDO("mysql:host=$db_host;dbname=$db_name", $db_user, $db_pass);
                    $query = "UPDATE users SET password = :password WHERE user = :user;";
                    $stmt = $pdo->prepare($query);
                    $stmt->bindParam(':password', $pass_md5);
                    $stmt->bindParam(':user', $username);
                    $stmt->execute();
                    $message = "Password successfully changed!";
                } catch (PDOException $e) {
                    $error = "Database error: " . $e->getMessage();
                }
            }
            // Regenerate numbers
            $_SESSION['captcha_num1'] = rand(1, 10);
            $_SESSION['captcha_num2'] = rand(1, 10);
            $num1 = $_SESSION['captcha_num1'];
            $num2 = $_SESSION['captcha_num2'];
            $answer = $num1 + $num2;
        }
    }
}

// Low/Medium/High multi-step form simulation
if ($level !== 'impossible' && isset($_POST['SubmitCaptcha']) && $step == 1) {
    $user_ans = isset($_POST['captcha_ans']) ? intval($_POST['captcha_ans']) : 0;
    if ($user_ans == $answer) {
        $step = 2;
        if ($level == 'high') {
            setcookie('captcha_bypass', '1', time() + 300, '/');
        }
    } else {
        $error = "Incorrect CAPTCHA answer.";
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Insecure CAPTCHA Challenge</h2>
    <p>Change your password by proving you are a human via mathematical CAPTCHA. Toggle levels to inspect CAPTCHA bypasses.</p>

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

    <?php if ($level !== 'impossible' && $step == 1): ?>
        <!-- Step 1: Solve Captcha -->
        <form method="POST" action="" style="margin: 25px 0;">
            <input type="hidden" name="step" value="1">
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); padding: 15px; border-radius: 8px; margin-bottom: 20px;">
                <label style="font-weight: 700;">Prove you are human:</label>
                <div style="font-size: 18px; margin: 10px 0; color: var(--accent-purple); font-family: 'Fira Code', monospace;">
                    <?php echo $num1; ?> + <?php echo $num2; ?> = ?
                </div>
                <input type="number" name="captcha_ans" class="form-control" placeholder="Your Answer" required>
            </div>
            <button type="submit" name="SubmitCaptcha" class="btn-cyber">Verify CAPTCHA</button>
        </form>
    <?php elseif ($level !== 'impossible' && $step == 2): ?>
        <!-- Step 2: Change Password -->
        <form method="POST" action="" style="margin: 25px 0;">
            <input type="hidden" name="step" value="2">
            <?php if ($level == 'medium'): ?>
                <input type="hidden" name="passed_captcha" value="true">
            <?php endif; ?>
            <div class="form-group">
                <label for="password_new">New Password:</label>
                <input type="password" id="password_new" name="password_new" class="form-control" required autocomplete="off">
            </div>
            <div class="form-group">
                <label for="password_conf">Confirm New Password:</label>
                <input type="password" id="password_conf" name="password_conf" class="form-control" required autocomplete="off">
            </div>
            <button type="submit" name="Change" class="btn-cyber">Change Password</button>
        </form>
    <?php else: ?>
        <!-- Impossible Single Step Form -->
        <form method="POST" action="" style="margin: 25px 0;">
            <div class="form-group">
                <label for="password_new">New Password:</label>
                <input type="password" id="password_new" name="password_new" class="form-control" required autocomplete="off">
            </div>
            <div class="form-group">
                <label for="password_conf">Confirm New Password:</label>
                <input type="password" id="password_conf" name="password_conf" class="form-control" required autocomplete="off">
            </div>
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); padding: 15px; border-radius: 8px; margin-bottom: 20px;">
                <label style="font-weight: 700;">Prove you are human:</label>
                <div style="font-size: 18px; margin: 10px 0; color: var(--accent-purple); font-family: 'Fira Code', monospace;">
                    <?php echo $num1; ?> + <?php echo $num2; ?> = ?
                </div>
                <input type="number" name="captcha_ans" class="form-control" placeholder="Your Answer" required>
            </div>
            <button type="submit" name="Change" class="btn-cyber">Change Password</button>
        </form>
    <?php endif; ?>
</div>

<div class="cyber-card">
    <div class="tab-container">
        <div class="tabs">
            <button class="tab-btn active" data-tab="tab-hint">Hint / Instructions</button>
            <button class="tab-btn" data-tab="tab-code-low">Low Code</button>
            <button class="tab-btn" data-tab="tab-code-med">Medium Code</button>
            <button class="tab-btn" data-tab="tab-code-high">High Code</button>
            <button class="tab-btn" data-tab="tab-code-imp">Impossible Code</button>
            <button class="tab-btn" data-tab="tab-code-compare">Compare All</button>
        </div>

        <div id="tab-hint" class="tab-pane active">
            <h3>Insecure CAPTCHA Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> The application trusts the state transition POST parameter `step=2`. You can bypass CAPTCHA solving entirely by directly executing a POST request with `step=2`, `password_new=changed`, `password_conf=changed`, and `Change=1`.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Checks if `passed_captcha=true` is submitted. You can bypass the verification step by adding `passed_captcha=true` directly into the final change parameters.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> High level sets a cookie `captcha_bypass=1` in Step 1. Change password by providing the `captcha_bypass=1` cookie manually.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> The CAPTCHA validation occurs server-side in the *same* step as the password update execution, validating the math answer stored in the active session.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Captcha - Low Security Level</span>
if ($step == 2) {
    // updates password directly without checking CAPTCHA state
    $query = "UPDATE users SET password = '$pass_md5'...;";
}
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Captcha - Medium Security Level</span>
// Trusts parameter passed_captcha from request
if ($step == 2 && $_POST['passed_captcha'] === 'true') {
    $query = "UPDATE users SET password = '$pass_md5'...;";
}
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Captcha - High Security Level</span>
// Verifies captcha status via client-side controllable cookies
if ($step == 2 && $_COOKIE['captcha_bypass'] == '1') {
    $query = "UPDATE users SET password = '$pass_md5'...;";
}
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Captcha - Impossible Level</span>
// Performs update and math captcha check synchronously
if ($user_ans === $_SESSION['answer']) {
    $stmt = $pdo->prepare("UPDATE users SET password = :password...;");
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
if ($step == 2) {
    // updates directly
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
if ($step == 2 && $passed === 'true') {
    // updates
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
if ($step == 2 && $cookie == '1') {
    // updates
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
if ($ans === $real_ans) {
    // PDO prepared stmt update
}
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
