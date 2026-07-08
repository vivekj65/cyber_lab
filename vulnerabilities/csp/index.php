<?php
require_once('../../db_connect.php');

$html = '';
$level = getSecurityLevel();

// Set appropriate headers based on level
if ($level == 'low') {
    header("Content-Security-Policy: script-src 'self' https://*;");
} 
elseif ($level == 'medium') {
    header("Content-Security-Policy: script-src 'self' 'unsafe-inline' 'unsafe-eval';");
} 
elseif ($level == 'high') {
    // Allows specific domains, but they host JSONP endpoints which allow bypass
    header("Content-Security-Policy: script-src 'self' https://ajax.googleapis.com https://cdnjs.cloudflare.com;");
} 
elseif ($level == 'impossible') {
    $nonce = bin2hex(random_bytes(16));
    header("Content-Security-Policy: script-src 'self' 'nonce-" . $nonce . "';");
}

if (isset($_POST['include_url'])) {
    $url = $_POST['include_url'];
    if ($level == 'low' || $level == 'medium' || $level == 'high') {
        $html = "<script src='" . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . "'></script>";
    } 
    elseif ($level == 'impossible') {
        // Blocks direct inclusion unless matches strict formats (no external JS input trusted)
        $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>External script inclusion is completely blocked in Impossible mode.</p>";
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>CSP Bypass Challenge</h2>
    <p>Submit an external script URL to include in the page. Inspect active Content-Security-Policy headers in developer console and try to execute arbitrary JS.</p>

    <form method="POST" action="" style="margin: 25px 0;">
        <div class="form-group">
            <label for="include_url">Script URL / Payload:</label>
            <input type="text" id="include_url" name="include_url" class="form-control" placeholder="e.g. https://evil.com/exploit.js" required>
        </div>
        <button type="submit" class="btn-cyber">Include Script</button>
    </form>

    <?php if ($html !== ''): ?>
        <div class="cyber-alert alert-success" style="flex-direction: column; align-items: flex-start;">
            <strong>Output Script Tag:</strong>
            <code style="word-break: break-all; margin-top:5px;"><?php echo htmlspecialchars($html); ?></code>
        </div>
        <!-- Load actual script output -->
        <?php 
        // For impossible level, we include nonce in inline wrappers
        if ($level == 'impossible') {
            echo $html;
        } else {
            echo $html;
        }
        ?>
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
            <h3>CSP Bypass Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> CSP header: <code style="color: var(--accent-cyan);">script-src 'self' https://*;</code>. Load a script from any external HTTPS domain hosting script codes.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> CSP header: <code style="color: var(--accent-cyan);">script-src 'self' 'unsafe-inline';</code>. Submit raw script injections or inline event targets directly.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> CSP header limits scripts to <code style="color: var(--accent-cyan);">https://ajax.googleapis.com</code>. Bypass using JSONP callback APIs hosted on Google CDN, e.g. <code style="color: var(--accent-cyan);">https://ajax.googleapis.com/ajax/libs/angularjs/1.5.6/angular.min.js</code> combined with Angular expression injection.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Strictly uses random nonces generated per-request. Script execution fails unless an exact cryptographic nonce attribute is supplied.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// CSP Bypass - Low Level</span>
header("Content-Security-Policy: script-src 'self' https://*;");
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// CSP Bypass - Medium Level</span>
header("Content-Security-Policy: script-src 'self' 'unsafe-inline' 'unsafe-eval';");
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// CSP Bypass - High Level</span>
header("Content-Security-Policy: script-src 'self' https://ajax.googleapis.com;");
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// CSP Bypass - Impossible Level</span>
$nonce = bin2hex(random_bytes(16));
header("Content-Security-Policy: script-src 'self' 'nonce-" . $nonce . "';");
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
header("CSP: script-src 'self' https://*;");
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
header("CSP: script-src 'self' 'unsafe-inline';");
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
header("CSP: script-src 'self' https://ajax.googleapis.com;");
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
header("CSP: script-src 'self' 'nonce-{$nonce}';");
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
