<?php
require_once('../../db_connect.php');

$html = '';

if (isset($_GET['name'])) {
    $name = $_GET['name'];
    $level = getSecurityLevel();

    if ($level == 'low') {
        // Direct output concatenation (Vulnerable to XSS)
        $html = "<p>Hello " . $name . "</p>";
    } 
    elseif ($level == 'medium') {
        // Attempts case-sensitive string replace for <script>
        // Bypassed by case mixing <sCrIpt> or nested <scr<script>ipt> tags
        $name = str_replace('<script>', '', $name);
        $html = "<p>Hello " . $name . "</p>";
    } 
    elseif ($level == 'high') {
        // Attempts case-insensitive regex validation to strip script contents
        // Bypassed using HTML event handlers (e.g. <img src=x onerror=alert(1)>)
        $name = preg_replace('/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $name);
        $html = "<p>Hello " . $name . "</p>";
    } 
    elseif ($level == 'impossible') {
        // Secured using htmlspecialchars
        $name = htmlspecialchars($name);
        $html = "<p>Hello " . $name . "</p>";
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Reflected XSS Challenge</h2>
    <p>Input your name below. The server will dynamically display the parameter value. Observe sanitization behavior across security modes.</p>

    <form method="GET" action="" style="margin: 25px 0;">
        <div class="form-group" style="display: flex; gap: 10px; align-items: flex-end; margin-bottom: 0;">
            <div style="flex-grow: 1;">
                <label for="name">Your Name:</label>
                <input type="text" id="name" name="name" class="form-control" placeholder="e.g. Mandar" required>
            </div>
            <button type="submit" class="btn-cyber" style="height: 45px;">Submit</button>
        </div>
    </form>

    <?php if ($html !== ''): ?>
        <div class="cyber-alert alert-success" style="flex-direction: column; align-items: flex-start;">
            <strong style="margin-bottom: 5px;">Server Response Rendered HTML:</strong>
            <div><?php echo $html; ?></div>
        </div>
        
        <div style="margin-top: 15px; font-size: 13px; color: var(--text-muted);">
            Escaped Response Text: <code style="color: var(--accent-cyan); font-family: 'Fira Code', monospace;"><?php echo htmlspecialchars($html); ?></code>
        </div>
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
            <h3>Reflected XSS Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Input is reflected back directly with no filters. Submit a tag such as <code style="color: var(--accent-cyan);">&lt;script&gt;alert(1)&lt;/script&gt;</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Strips exactly `<script>` case-sensitively. Try using mixed case <code style="color: var(--accent-cyan);">&lt;sCrIpt&gt;alert(1)&lt;/sCrIpt&gt;</code> or nested blocks.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Blocks case-insensitive script elements. You can run arbitrary JavaScript using HTML handlers in other tags, e.g. <code style="color: var(--accent-cyan);">&lt;img src=x onerror=alert(1)&gt;</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Secured via <code style="color: var(--accent-cyan);">htmlspecialchars()</code>, converting HTML brackets into harmless text entities.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Reflected XSS - Low Level</span>
$html = "<p>Hello " . $_GET['name'] . "</p>";
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Reflected XSS - Medium Level</span>
// Replaces &lt;script&gt; case-sensitively
$name = str_replace('&lt;script&gt;', '', $_GET['name']);
$html = "<p>Hello " . $name . "</p>";
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Reflected XSS - High Level</span>
// Case-insensitive strip of script tag sequences
$name = preg_replace('/&lt;(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $_GET['name']);
$html = "<p>Hello " . $name . "</p>";
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Reflected XSS - Impossible Level</span>
// Strictly HTML escapes inputs
$name = htmlspecialchars($_GET['name']);
$html = "<p>Hello " . $name . "</p>";
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// XSS - Low Level</span>
$html = "<p>Hello " . $_GET['name'] . "</p>";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// XSS - Medium Level</span>
$name = str_replace('&lt;script&gt;', '', ...);
$html = "<p>Hello " . $name . "</p>";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// XSS - High Level</span>
$name = preg_replace('/&lt;.*s.*c.*r.*i.*p.*t/i', ...);
$html = "<p>Hello " . $name . "</p>";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// XSS - Impossible Level</span>
$name = htmlspecialchars($_GET['name']);
$html = "<p>Hello " . $name . "</p>";
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
