<?php
require_once('../../db_connect.php');

$output = '';

if (isset($_POST['Submit'])) {
    $target = $_POST['ip'];
    $level = getSecurityLevel();

    // Standardize targets for security
    // We execute Windows commands safely by formatting target variables
    if ($level == 'low') {
        // Vulnerable command execution (direct concatenation)
        // Command syntax for Windows OS
        $cmd = "shell_exec('ping -n 2 ' . \$target)";
        $output = shell_exec("ping -n 2 " . $target);
    } 
    elseif ($level == 'medium') {
        // Blacklists '&&' and ';' but vulnerable to other operators like '|' or '&'
        $substitutions = array(
            '&&' => '',
            ';'  => '',
        );
        $target = str_replace(array_keys($substitutions), array_values($substitutions), $target);
        
        $cmd = "shell_exec('ping -n 2 ' . \$target)";
        $output = shell_exec("ping -n 2 " . $target);
    } 
    elseif ($level == 'high') {
        // Attempts to filter out almost all shell redirection chars except newlines
        // (Windows OS treats newlines or %0a in commands as delimiter commands)
        $substitutions = array(
            '&'  => '',
            ';'  => '',
            '| ' => '',
            '-'  => '',
            '$'  => '',
            '('  => '',
            ')'  => '',
            '`'  => '',
            '||' => '',
        );
        $target = str_replace(array_keys($substitutions), array_values($substitutions), $target);
        
        $cmd = "shell_exec('ping -n 2 ' . \$target)";
        $output = shell_exec("ping -n 2 " . $target);
    } 
    elseif ($level == 'impossible') {
        // Secure execution: split input by dots and verify each octet is strictly numeric (IP checks)
        $octets = explode('.', $target);
        
        if ((key_exists(0, $octets)) && (key_exists(1, $octets)) && (key_exists(2, $octets)) && (key_exists(3, $octets)) 
            && (is_numeric($octets[0])) && (is_numeric($octets[1])) && (is_numeric($octets[2])) && (is_numeric($octets[3])) 
            && (sizeof($octets) == 4)) {
            
            $target = $octets[0] . '.' . $octets[1] . '.' . $octets[2] . '.' . $octets[3];
            $cmd = "shell_exec('ping -n 2 ' . \$target)";
            $output = shell_exec("ping -n 2 " . $target);
        } else {
            $output = "Error: Input must be a valid IPv4 address (e.g. 127.0.0.1).";
        }
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Command Injection Challenge</h2>
    <p>Submit an IP address to ping from the server. Check how parameter construction interacts with shell execution across security levels.</p>

    <form method="POST" action="" style="margin: 25px 0;">
        <div class="form-group" style="display: flex; gap: 10px; align-items: flex-end; margin-bottom: 0;">
            <div style="flex-grow: 1;">
                <label for="ip">IP Address:</label>
                <input type="text" id="ip" name="ip" class="form-control" placeholder="e.g. 127.0.0.1" required>
            </div>
            <button type="submit" name="Submit" class="btn-cyber" style="height: 45px;">Ping IP</button>
        </div>
    </form>

    <?php if ($output !== ''): ?>
        <div class="cyber-alert alert-success" style="flex-direction: column; align-items: flex-start; max-height: 400px; overflow-y: auto;">
            <strong style="margin-bottom: 5px;">Output:</strong>
            <pre style="font-family: 'Fira Code', monospace; font-size: 13px; white-space: pre-wrap; margin: 0;"><?php echo htmlspecialchars($output); ?></pre>
        </div>
        
        <?php if (isset($cmd)): ?>
            <div style="margin-top: 15px; font-size: 13px; color: var(--text-muted);">
                Server Script Execution: <code style="color: var(--accent-cyan); font-family: 'Fira Code', monospace;"><?php echo htmlspecialchars($cmd); ?></code>
            </div>
        <?php endif; ?>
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
            <h3>Command Injection Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Concatenates variables directly into the command payload. Execute multiple commands using operators like <code style="color: var(--accent-cyan);">127.0.0.1 & whoami</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Simple blacklisting filters out standard delimiters like `&&` and `;`. You can bypass it using alternative operators like pipe <code style="color: var(--accent-cyan);">127.0.0.1 | whoami</code> or a single ampersand.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Heavy filter lists remove redirection operators, but do not strip URL/newline encoding. Sending a command split by a newline character allows running arbitrary shell commands.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> The application parses the input string, extracts the 4 numbers between dots, verifies they are digits, and reconstructs a clean IPv4 address before executing.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Command Injection - Low Level</span>
$output = shell_exec("ping -n 2 " . $target);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Command Injection - Medium Level</span>
$substitutions = array('&&' => '', ';' => '');
$target = str_replace(array_keys($substitutions), array_values($substitutions), $target);
$output = shell_exec("ping -n 2 " . $target);
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Command Injection - High Level</span>
$substitutions = array('&' => '', ';' => '', '|' => '', '-' => '', '$' => '');
$target = str_replace(array_keys($substitutions), array_values($substitutions), $target);
$output = shell_exec("ping -n 2 " . $target);
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Command Injection - Impossible Level</span>
$octets = explode('.', $target);
if (is_numeric($octets[0]) && is_numeric($octets[1]) && is_numeric($octets[2]) && is_numeric($octets[3])) {
    $target = $octets[0] . '.' . $octets[1] . '.' . $octets[2] . '.' . $octets[3];
    $output = shell_exec("ping -n 2 " . $target);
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
<span class="hl-comment">// Command Injection - Low</span>
$output = shell_exec("ping -n 2 " . $target);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// Command Injection - Medium</span>
$substitutions = array('&&' => '', ';' => '');
$target = str_replace(..., $target);
$output = shell_exec("ping...");
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// Command Injection - High</span>
$substitutions = array('&' => '', ';'=> '', ...);
$target = str_replace(..., $target);
$output = shell_exec("ping...");
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// Command Injection - Impossible</span>
$octets = explode('.', $target);
if (is_numeric($octets[0]) && ...) {
    $output = shell_exec("ping...");
}
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
