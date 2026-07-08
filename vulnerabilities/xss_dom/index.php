<?php
require_once('../../db_connect.php');

$level = getSecurityLevel();

// Serverside parameters
$default_lang = "English";

if ($level == 'high') {
    // High Level: Server verifies default query parameter against whitelist
    // Bypassed by using browser hashes (#) since hashes are not sent to the server!
    if (isset($_GET['default'])) {
        $check_lang = strtolower($_GET['default']);
        if ($check_lang == 'english' || $check_lang == 'french' || $check_lang == 'german' || $check_lang == 'spanish') {
            $default_lang = $_GET['default'];
        }
    }
} 
elseif ($level == 'impossible') {
    // Impossible Level: Server does strict validation too, but client uses safe innerText
    if (isset($_GET['default'])) {
        $default_lang = $_GET['default'];
    }
}
else {
    // Low and Medium: Server just passes the query parameter
    if (isset($_GET['default'])) {
        $default_lang = $_GET['default'];
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>DOM-Based XSS Challenge</h2>
    <p>Select a default language for the interface. Toggle levels to explore how client scripts handle parameter injection.</p>

    <div style="margin: 25px 0;">
        <form name="langForm" method="GET" action="">
            <div class="form-group" style="display: flex; gap: 10px; align-items: flex-end; margin-bottom: 0;">
                <div style="flex-grow: 1;">
                    <label for="default">Select Language:</label>
                    <select name="default" id="default" class="form-control" style="cursor: pointer;">
                        <option value="English">English</option>
                        <option value="French">French</option>
                        <option value="German">German</option>
                        <option value="Spanish">Spanish</option>
                    </select>
                </div>
                <button type="submit" class="btn-cyber" style="height: 45px;">Select</button>
            </div>
        </form>
    </div>

    <div class="cyber-alert alert-success" style="flex-direction: column; align-items: flex-start;">
        <strong>Client Output Render:</strong>
        <div style="margin-top: 10px;">
            <label>Language choice registered in DOM: </label>
            <span id="lang-render">
                <script>
                    // Parse parameter
                    var urlParams = new URLSearchParams(window.location.search);
                    var lang = urlParams.get('default');
                    if (!lang) lang = "<?php echo htmlspecialchars($default_lang, ENT_QUOTES, 'UTF-8'); ?>";
                    
                    var level = "<?php echo $level; ?>";

                    if (level === 'low') {
                        // Low Level: Direct document.write
                        document.write("<strong style='color: var(--accent-purple);'>" + lang + "</strong>");
                    } 
                    elseif (level === 'medium') {
                        // Medium Level: Simple script tag filter (client-side)
                        // Bypassed by using event handlers, e.g. <img src=x onerror=...>
                        if (lang.indexOf("<script") !== -1) {
                            lang = lang.replace(/<script/i, "");
                        }
                        document.write("<strong style='color: var(--accent-purple);'>" + lang + "</strong>");
                    } 
                    elseif (level === 'high') {
                        // High Level: Server checks parameter, but hash parameters can bypass it
                        // Try loading: index.php?default=English#<img src=x onerror=alert(1)>
                        // We extract the hash content on the client side
                        var fullUrl = window.location.href;
                        if (fullUrl.indexOf("#") !== -1) {
                            var hashPayload = decodeURIComponent(fullUrl.substring(fullUrl.indexOf("#") + 1));
                            lang = hashPayload;
                        }
                        document.write("<strong style='color: var(--accent-purple);'>" + lang + "</strong>");
                    } 
                    elseif (level === 'impossible') {
                        // Impossible Level: Uses textContent to write securely, avoiding injection
                        var container = document.getElementById("lang-render");
                        var strong = document.createElement("strong");
                        strong.style.color = "var(--accent-purple)";
                        strong.textContent = lang;
                        container.appendChild(strong);
                    }
                </script>
            </span>
        </div>
    </div>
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
            <h3>DOM XSS Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Renders parameter values raw into DOM. Send script tag payloads: <code style="color: var(--accent-cyan);">?default=&lt;script&gt;alert(1)&lt;/script&gt;</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Client script filters `<script`. Bypass using tags with event handlers: <code style="color: var(--accent-cyan);">?default=&lt;img src=x onerror=alert(1)&gt;</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Server validates parameter against a whitelist. However, client script also checks `window.location.href` for hash fragment strings. Since the hash component is never sent to the server, load: <code style="color: var(--accent-cyan);">index.php?default=English#&lt;img src=x onerror=alert(1)&gt;</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Modifies target DOM objects securely using `element.textContent` instead of writing HTML text fragments.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// DOM XSS - Low Level</span>
var lang = urlParams.get('default');
document.write("&lt;strong&gt;" + lang + "&lt;/strong&gt;");
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// DOM XSS - Medium Level</span>
if (lang.indexOf("&lt;script") !== -1) {
    lang = lang.replace(/&lt;script/i, "");
}
document.write("&lt;strong&gt;" + lang + "&lt;/strong&gt;");
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// DOM XSS - High Level</span>
// Server-side validates 'default' parameter
// Bypassed by appending client hash parameter which is never sent to server
var hash = window.location.href.substring(window.location.href.indexOf("#") + 1);
document.write("&lt;strong&gt;" + hash + "&lt;/strong&gt;");
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// DOM XSS - Impossible Level</span>
var strong = document.createElement("strong");
strong.textContent = lang; // Safe text injection
container.appendChild(strong);
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
var lang = urlParams.get('default');
document.write(lang);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
lang = lang.replace(/&lt;script/i, "");
document.write(lang);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
// Whitelisted on server
// Client splits by hash: location.href.substring(...)
document.write(hash);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
var strong = document.createElement("strong");
strong.textContent = lang;
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
