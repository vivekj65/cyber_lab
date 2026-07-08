<?php
require_once('../../db_connect.php');

$html = '';
$error = '';
$included_content = '';

if (isset($_GET['page'])) {
    $file = $_GET['page'];
    $level = getSecurityLevel();
    
    if ($level == 'low') {
        // Direct include (Vulnerable to LFI/RFI)
        // Set warning handler to show custom error instead of breaking execution
        ob_start();
        $success = @include($file);
        $included_content = ob_get_clean();
        
        if ($success === false) {
            $error = "Failed to include file: " . htmlspecialchars($file);
        }
    } 
    elseif ($level == 'medium') {
        // Simple str_replace for directory traversal and HTTP prefixes
        // Bypassed using nested characters: ....// or http://http://
        $file = str_replace(array("../", "http://", "https://", "..\\"), "", $file);
        
        ob_start();
        $success = @include($file);
        $included_content = ob_get_clean();
        
        if ($success === false) {
            $error = "Failed to include file: " . htmlspecialchars($file);
        }
    } 
    elseif ($level == 'high') {
        // Input must match prefix file* or include.php
        // Bypassed using subdirectory syntax: file/../../../../windows/win.ini
        if (fnmatch("file*", $file) || $file == "include.php") {
            ob_start();
            $success = @include($file);
            $included_content = ob_get_clean();
            
            if ($success === false) {
                $error = "Failed to include file: " . htmlspecialchars($file);
            }
        } else {
            $error = "Security Access Denied: File path must start with 'file' prefix.";
        }
    } 
    elseif ($level == 'impossible') {
        // Strict whitelist check
        $whitelist = array("file1.php", "file2.php", "file3.php");
        if (in_array($file, $whitelist)) {
            ob_start();
            $success = @include($file);
            $included_content = ob_get_clean();
            
            if ($success === false) {
                $error = "Failed to include file: " . htmlspecialchars($file);
            }
        } else {
            $error = "Security Access Denied: Unauthorized file path requested.";
        }
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>File Inclusion Challenge</h2>
    <p>Select a file to dynamically render its content on the page. Test local path traversal parameters.</p>
    
    <div style="display: flex; gap: 15px; margin: 25px 0;">
        <a href="?page=file1.php" class="btn-cyber btn-cyber-outline">Load File 1</a>
        <a href="?page=file2.php" class="btn-cyber btn-cyber-outline">Load File 2</a>
        <a href="?page=file3.php" class="btn-cyber btn-cyber-outline">Load File 3</a>
    </div>

    <?php if ($error): ?>
        <div class="cyber-alert alert-error">
            <strong>Error:</strong> <?php echo $error; ?>
        </div>
    <?php endif; ?>

    <?php if ($included_content !== ''): ?>
        <div class="cyber-alert alert-success" style="flex-direction: column; align-items: flex-start; max-height: 300px; overflow-y: auto;">
            <strong style="margin-bottom: 5px;">Rendered File Content:</strong>
            <div style="width: 100%; font-family: 'Fira Code', monospace; font-size: 13px;"><?php echo $included_content; ?></div>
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
            <h3>File Inclusion Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Directly includes the input parameter page. Submit a system target path (e.g. <code style="color: var(--accent-cyan);">?page=..\..\..\..\..\..\..\..\..\..\..\..\..\..\..\..\..\..\windows\win.ini</code> on Windows) or attempt remote includes.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Removes traversal keys `../` and protocol headers once. Bypass this using nested replacement keys like <code style="color: var(--accent-cyan);">?page=....//....//....//....//....//....//....//....//windows/win.ini</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> File name must start with `file`. Bypass this check by supplying a file subdirectory traversal: <code style="color: var(--accent-cyan);">?page=file/../../../../../../../../../../../../../../windows/win.ini</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Secured via a strict whitelist array check. Only files explicitly cataloged can be resolved.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// File Inclusion - Low Level</span>
$file = $_GET['page'];
include($file);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// File Inclusion - Medium Level</span>
// Replaces traversal strings once
$file = str_replace(array('../', 'http://', 'https://'), '', $_GET['page']);
include($file);
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// File Inclusion - High Level</span>
// Checks if filename starts with file prefix
if (fnmatch("file*", $file)) {
    include($file);
}
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// File Inclusion - Impossible Level</span>
// Whitelists exact filenames securely
$whitelist = array("file1.php", "file2.php", "file3.php");
if (in_array($file, $whitelist)) {
    include($file);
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
<span class="hl-comment">// LFI - Low Level</span>
$file = $_GET['page'];
include($file);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// LFI - Medium Level</span>
$file = str_replace(array('../', ...), '', $_GET['page']);
include($file);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// LFI - High Level</span>
if (fnmatch("file*", $file)) {
    include($file);
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// LFI - Impossible Level</span>
$whitelist = array("file1.php", ...);
if (in_array($file, $whitelist)) { include($file); }
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
