<?php
require_once('../../db_connect.php');

$html = '';
$level = getSecurityLevel();

if (isset($_POST['Submit'])) {
    if ($level == 'low') {
        if (!isset($_SESSION['last_session_id'])) {
            $_SESSION['last_session_id'] = 100;
        }
        $_SESSION['last_session_id']++;
        $cookie_val = $_SESSION['last_session_id'];
        
        setcookie("dvwaSession", $cookie_val, time() + 3600, "/");
        $html = "<p class='alert-success' style='padding: 10px; border-radius: 8px;'>Cookie <code>dvwaSession</code> set to: <strong>$cookie_val</strong> (Sequential integer)</p>";
    } 
    elseif ($level == 'medium') {
        $cookie_val = time();
        
        setcookie("dvwaSession", $cookie_val, time() + 3600, "/");
        $html = "<p class='alert-success' style='padding: 10px; border-radius: 8px;'>Cookie <code>dvwaSession</code> set to: <strong>$cookie_val</strong> (Unix Timestamp)</p>";
    } 
    elseif ($level == 'high') {
        $cookie_val = md5(time());
        
        setcookie("dvwaSession", $cookie_val, time() + 3600, "/");
        $html = "<p class='alert-success' style='padding: 10px; border-radius: 8px;'>Cookie <code>dvwaSession</code> set to: <strong>$cookie_val</strong> (MD5 hash of timestamp)</p>";
    } 
    elseif ($level == 'impossible') {
        // Impossible level sets a cryptographically secure token using sha256 of random bytes
        $cookie_val = hash('sha256', random_bytes(32));
        
        setcookie("dvwaSession", $cookie_val, time() + 3600, "/", "", true, true); // Secure and HttpOnly flags active
        $html = "<p class='alert-success' style='padding: 10px; border-radius: 8px;'>Cookie <code>dvwaSession</code> set securely with HttpOnly & Secure flags: <strong>$cookie_val</strong></p>";
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Weak Session IDs Challenge</h2>
    <p>Generate a session identifier cookie. Analyze cookie values to predict subsequent session cookies and attempt session hijacking.</p>

    <form method="POST" action="" style="margin: 25px 0;">
        <button type="submit" name="Submit" class="btn-cyber">Generate Cookie</button>
    </form>

    <?php if ($html !== ''): ?>
        <div style="margin-top: 20px;"><?php echo $html; ?></div>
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
            <h3>Weak Session ID Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> The session cookie is simply incremented sequentially by 1 on each execution. Generate multiple cookies to observe the pattern.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Cookie value is set to the current Unix timestamp (seconds elapsed since Jan 1, 1970). This is highly predictable.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Cookie value is an MD5 hash. Decrypting the hash reveals it is simply the MD5 hash of the Unix timestamp.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Cookie value is generated via secure cryptographic random bytes, and set with secure/httponly flags to block scripts.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Weak Session IDs - Low Security Level</span>
$cookie_val = $_SESSION['last_session_id']++;
setcookie("dvwaSession", $cookie_val);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Weak Session IDs - Medium Security Level</span>
$cookie_val = time();
setcookie("dvwaSession", $cookie_val);
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Weak Session IDs - High Security Level</span>
$cookie_val = md5(time());
setcookie("dvwaSession", $cookie_val);
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Weak Session IDs - Impossible Level</span>
$cookie_val = hash('sha256', random_bytes(32));
setcookie("dvwaSession", $cookie_val, 0, "/", "", true, true);
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
$cookie_val = $_SESSION['last_id']++;
setcookie("dvwaSession", $cookie_val);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
$cookie_val = time();
setcookie("dvwaSession", $cookie_val);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
$cookie_val = md5(time());
setcookie("dvwaSession", $cookie_val);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
$cookie = hash('sha256', random_bytes(32));
setcookie("dvwaSession", $cookie, 0, "/", "", true, true);
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
