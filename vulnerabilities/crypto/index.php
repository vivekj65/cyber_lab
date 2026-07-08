<?php
require_once('../../db_connect.php');

$html = '';
$level = getSecurityLevel();
$error = '';
$msg = '';

$message_input = isset($_POST['message']) ? $_POST['message'] : 'test_message';
$signature_input = isset($_POST['signature']) ? $_POST['signature'] : '';

// Secure key stored in session for Impossible level
if (!isset($_SESSION['secure_hmac_key'])) {
    $_SESSION['secure_hmac_key'] = bin2hex(random_bytes(32));
}

if (isset($_POST['Submit'])) {
    if ($level == 'low') {
        // MD5 hash check
        $expected = md5($message_input);
        if ($signature_input === $expected) {
            $msg = "Signature Verified! Authentic Message.";
        } else {
            $error = "Signature Mismatch. Expected MD5: " . $expected;
        }
    } 
    elseif ($level == 'medium') {
        // SHA1 with static salt
        $salt = "cyber_portal_salt_123";
        $expected = sha1($message_input . $salt);
        if ($signature_input === $expected) {
            $msg = "Signature Verified! Authentic Message.";
        } else {
            $error = "Signature Mismatch. Expected SHA1: " . $expected;
        }
    } 
    elseif ($level == 'high') {
        // Weak AES encryption with hardcoded key/IV
        // Attacker can easily decrypt or encrypt any string
        $key = "static_key_12345";
        $iv = "static_iv_123456";
        
        $expected = bin2hex(openssl_encrypt($message_input, 'aes-128-cbc', $key, 0, $iv));
        if ($signature_input === $expected) {
            $msg = "Signature Verified! Authentic Message.";
        } else {
            $error = "Signature Mismatch. Expected AES (Hex): " . $expected;
        }
    } 
    elseif ($level == 'impossible') {
        // Cryptographically secure HMAC signature using dynamic key
        $key = $_SESSION['secure_hmac_key'];
        $expected = hash_hmac('sha256', $message_input, $key);
        if (hash_equals($expected, $signature_input)) {
            $msg = "Signature Verified securely using HMAC-SHA256!";
        } else {
            $error = "Signature Mismatch. Unauthorized or modified message.";
        }
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Cryptography Verification Challenge</h2>
    <p>Submit a text message and its cryptographic signature to verify authenticity. Deconstruct algorithms across security levels.</p>

    <?php if ($msg): ?>
        <div class="cyber-alert alert-success">
            <strong>Verified:</strong> <?php echo $msg; ?>
        </div>
    <?php endif; ?>
    
    <?php if ($error): ?>
        <div class="cyber-alert alert-error">
            <strong>Error:</strong> <?php echo $error; ?>
        </div>
    <?php endif; ?>

    <form method="POST" action="" style="margin: 25px 0;">
        <div class="form-group">
            <label for="message">Message Text:</label>
            <input type="text" id="message" name="message" class="form-control" value="<?php echo htmlspecialchars($message_input); ?>" required>
        </div>
        
        <div class="form-group">
            <label for="signature">Cryptographic Signature:</label>
            <input type="text" id="signature" name="signature" class="form-control" placeholder="Paste signature here" value="<?php echo htmlspecialchars($signature_input); ?>" required>
        </div>
        
        <button type="submit" name="Submit" class="btn-cyber">Verify Signature</button>
    </form>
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
            <h3>Cryptography Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Re-generates signature verification using raw, unsalted MD5 hashes. You can forge signatures easily using local MD5 generators.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Verifies signature using SHA1 with a weak, static salt string (<code style="color: var(--accent-cyan);">cyber_portal_salt_123</code>) appended to the message.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Uses AES-128-CBC encryption. The key (<code style="color: var(--accent-cyan);">static_key_12345</code>) and IV (<code style="color: var(--accent-cyan);">static_iv_123456</code>) are hardcoded, enabling attackers to decrypt files or generate custom signatures.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Uses cryptographically secure HMAC-SHA256 signature verification. The key is generated dynamically via random bytes.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Cryptography - Low Level</span>
$expected = md5($message);
if ($signature === $expected) { ... }
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Cryptography - Medium Level</span>
$salt = "cyber_portal_salt_123";
$expected = sha1($message . $salt);
if ($signature === $expected) { ... }
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Cryptography - High Level</span>
$key = "static_key_12345";
$iv = "static_iv_123456";
$expected = bin2hex(openssl_encrypt($message, 'aes-128-cbc', $key, 0, $iv));
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Cryptography - Impossible Level</span>
$expected = hash_hmac('sha256', $message, $session_key);
if (hash_equals($expected, $signature)) { ... }
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
$expected = md5($message);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
$expected = sha1($message . $salt);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
$expected = openssl_encrypt(..., $key, $iv);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
$expected = hash_hmac('sha256', $message, $key);
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
