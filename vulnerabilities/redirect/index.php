<?php
require_once('../../db_connect.php');

$html = '';
$level = getSecurityLevel();
$error = '';

if (isset($_GET['redirect'])) {
    $url = $_GET['redirect'];
    
    if ($level == 'low') {
        // Direct open redirect
        header("Location: " . $url);
        exit;
    } 
    elseif ($level == 'medium') {
        // Simple substring check: checks if 'localhost' or HTTP_HOST is present
        // Bypassed via: http://evil.com/localhost or http://evil.com?host=localhost
        if (stripos($url, $_SERVER['HTTP_HOST']) !== false || stripos($url, 'localhost') !== false) {
            header("Location: " . $url);
            exit;
        } else {
            $error = "Access Denied: Redirect destination must be local domain.";
        }
    } 
    elseif ($level == 'high') {
        // Blocks schemas (http:// and https://)
        // Bypassed using protocol-relative redirect: //evil.com
        if (stripos($url, "http://") === false && stripos($url, "https://") === false) {
            header("Location: " . $url);
            exit;
        } else {
            $error = "Access Denied: Absolute URL redirects are blocked.";
        }
    } 
    elseif ($level == 'impossible') {
        // Whitelists parameters against exact allowed targets
        $whitelist = array(
            "index.php" => "index.php",
            "info" => "../sqli/index.php"
        );
        
        if (array_key_exists($url, $whitelist)) {
            header("Location: " . $whitelist[$url]);
            exit;
        } else {
            $error = "Access Denied: Requested redirect target is not whitelisted.";
        }
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Open HTTP Redirect Challenge</h2>
    <p>Submit a redirection parameter target. Analyze validation filters and attempt relative or protocol-relative bypasses.</p>

    <div style="display: flex; gap: 15px; margin: 25px 0;">
        <a href="?redirect=index.php" class="btn-cyber btn-cyber-outline">Go to Lab Home</a>
        <a href="?redirect=info" class="btn-cyber btn-cyber-outline">Go to SQLi Lab</a>
    </div>

    <?php if ($error): ?>
        <div class="cyber-alert alert-error">
            <strong>Error:</strong> <?php echo htmlspecialchars($error); ?>
        </div>
    <?php endif; ?>

    <form method="GET" action="" style="margin: 25px 0;">
        <div class="form-group">
            <label for="redirect">Redirect Target URL:</label>
            <input type="text" id="redirect" name="redirect" class="form-control" placeholder="e.g. http://google.com" required>
        </div>
        <button type="submit" class="btn-cyber">Execute Redirect</button>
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
            <h3>Open Redirect Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Direct unvalidated redirect. Load any external site: <code style="color: var(--accent-cyan);">?redirect=http://google.com</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Verifies if the substring `localhost` is present. Load an external site appending the parameter: <code style="color: var(--accent-cyan);">?redirect=http://google.com?localhost</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Blocks `http://` and `https://` schemas. Bypass this using protocol-relative redirect notation: <code style="color: var(--accent-cyan);">?redirect=//google.com</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Strictly resolves redirects against an internal whitelist map.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Open Redirect - Low Level</span>
$url = $_GET['redirect'];
header("Location: " . $url);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Open Redirect - Medium Level</span>
if (stripos($url, 'localhost') !== false) {
    header("Location: " . $url);
}
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Open Redirect - High Level</span>
if (stripos($url, "http://") === false && stripos($url, "https://") === false) {
    header("Location: " . $url);
}
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Open Redirect - Impossible Level</span>
$whitelist = array("index.php" => "index.php", "info" => "sqli.php");
if (array_key_exists($url, $whitelist)) {
    header("Location: " . $whitelist[$url]);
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
header("Location: " . $_GET['redirect']);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
if (stripos($url, 'localhost') !== false) {
    header("Location: " . $url);
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
if (strpos($url, "http") === false) {
    header("Location: " . $url);
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
if (array_key_exists($url, $whitelist)) {
    header("Location: " . $whitelist[$url]);
}
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
