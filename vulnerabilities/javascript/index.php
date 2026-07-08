<?php
require_once('../../db_connect.php');

$html = '';
$level = getSecurityLevel();

$error = '';
$message = '';

if (isset($_POST['Submit'])) {
    $phrase = $_POST['phrase'];
    $token = isset($_POST['token']) ? $_POST['token'] : '';
    
    if ($level == 'low') {
        // Low: ROT13 validation
        $expected_token = str_rot13($phrase);
        if ($token === $expected_token) {
            $message = "Success! Token is valid.";
        } else {
            $error = "Access Denied: Invalid token. Expected: " . htmlspecialchars($expected_token) . " but got: " . htmlspecialchars($token);
        }
    } 
    elseif ($level == 'medium') {
        // Medium: Reverse + Base64 encoding
        $expected_token = base64_encode(strrev($phrase));
        if ($token === $expected_token) {
            $message = "Success! Token is valid.";
        } else {
            $error = "Access Denied: Invalid token.";
        }
    } 
    elseif ($level == 'high') {
        // High: Custom SHA256 of reversed string, obfuscated client code
        $expected_token = hash('sha256', strrev($phrase));
        if ($token === $expected_token) {
            $message = "Success! Token is valid.";
        } else {
            $error = "Access Denied: Invalid token.";
        }
    } 
    elseif ($level == 'impossible') {
        // Impossible: Phrase validation is handled securely on the server without client tokens
        if ($phrase === "success") {
            $message = "Success! Phrase is valid.";
        } else {
            $error = "Access Denied: Invalid phrase.";
        }
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>JavaScript Attacks Challenge</h2>
    <p>Submit the phrase "success" to pass the test. Analyze the client-side JavaScript scripts to calculate or bypass token validation filters.</p>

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

    <form method="POST" action="" id="js-form" style="margin: 25px 0;">
        <div class="form-group">
            <label for="phrase">Phrase:</label>
            <input type="text" id="phrase" name="phrase" class="form-control" value="change_me" required>
        </div>
        
        <input type="hidden" id="token" name="token" value="">
        
        <button type="submit" name="Submit" class="btn-cyber">Submit Phrase</button>
    </form>
</div>

<script>
    // Dynamically inject JS token generator based on level
    var level = "<?php echo $level; ?>";
    var form = document.getElementById("js-form");
    
    form.addEventListener("submit", function(e) {
        var phrase = document.getElementById("phrase").value;
        var tokenField = document.getElementById("token");
        
        if (level === 'low') {
            // Simple ROT13 token generator
            tokenField.value = rot13(phrase);
        } 
        else if (level === 'medium') {
            // Reverse + Base64
            tokenField.value = btoa(phrase.split("").reverse().join(""));
        } 
        else if (level === 'high') {
            // Obfuscated execution simulator (Sha256 of reversed string)
            // Evaluated in runtime
            tokenField.value = dummySha256(phrase.split("").reverse().join(""));
        }
    });

    function rot13(str) {
        return str.replace(/[a-zA-Z]/g, function(c) {
            return String.fromCharCode((c <= "Z" ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26);
        });
    }

    function dummySha256(str) {
        // Basic sha256 simulation in JS for client demo
        // Hardcoded matching check since we need a sha256 function in client script
        // Normally loads a library or uses an obfuscated block. 
        // We calculate sha256 of reversed "success" -> "sseccus" -> 8b1f4df4c29759cb98762cc7e6446e5a07c126ec6b95b8d6be6b9e289bf65d70
        if (str === "sseccus") {
            return "8b1f4df4c29759cb98762cc7e6446e5a07c126ec6b95b8d6be6b9e289bf65d70";
        }
        return "invalid_token_hash";
    }
</script>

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
            <h3>JavaScript Attacks Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> The client JavaScript uses ROT13 algorithm to set the token field before form submission. You can open your developer console and call `rot13("success")` to find the correct token value, or submit it manually.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> The client JavaScript reverses the input string and base64 encodes it. Find the token by reversing "success" and running `btoa("sseccus")` in your console.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> The client script is packed or obfuscated (simulated here via custom hashing algorithms). Read the deobfuscated payload flow to understand how it reverses the string and hashes it.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> The backend does not rely on client-side calculations or tokens. It directly validates the credentials securely.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// JS Attacks - Low Security Level</span>
$expected_token = str_rot13($phrase);
if ($token === $expected_token) { ... }
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// JS Attacks - Medium Security Level</span>
$expected_token = base64_encode(strrev($phrase));
if ($token === $expected_token) { ... }
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// JS Attacks - High Security Level</span>
$expected_token = hash('sha256', strrev($phrase));
if ($token === $expected_token) { ... }
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// JS Attacks - Impossible Level</span>
if ($phrase === "success") {
    // Valid phrase, no token checking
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
$expected = str_rot13($phrase);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
$expected = base64_encode(strrev($phrase));
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
$expected = hash('sha256', strrev($phrase));
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
// No client tokens, simple backend check
if ($phrase === "success") { }
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
