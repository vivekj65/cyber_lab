<?php
$current_page = $_SERVER['SCRIPT_NAME'];
$sec_level = getSecurityLevel();
?>
<div class="sidebar">
    <div class="sidebar-logo">
        <h2>CyberLab Portal</h2>
    </div>
    
    <ul class="sidebar-menu">
        <li class="<?php echo (strpos($current_page, 'index.php') !== false && strpos($current_page, 'vulnerabilities') === false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/index.php">
                Dashboard
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/brute/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/brute/index.php">
                Brute Force
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/command_injection/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/command_injection/index.php">
                Command Injection
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/csrf/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/csrf/index.php">
                CSRF Protection
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/file_inclusion/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/file_inclusion/index.php">
                File Inclusion
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/upload/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/upload/index.php">
                File Upload
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/captcha/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/captcha/index.php">
                Insecure CAPTCHA
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/sqli/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/sqli/index.php">
                SQL Injection
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/sqli_blind/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/sqli_blind/index.php">
                SQL Injection (Blind)
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/weak_session/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/weak_session/index.php">
                Weak Session IDs
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/xss_dom/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/xss_dom/index.php">
                XSS (DOM)
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/xss/') !== false && strpos($current_page, '/xss_dom/') === false && strpos($current_page, '/xss_stored/') === false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/xss/index.php">
                XSS (Reflected)
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/xss_stored/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/xss_stored/index.php">
                XSS (Stored)
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/csp/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/csp/index.php">
                CSP Bypass
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/javascript/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/javascript/index.php">
                JavaScript Attacks
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/redirect/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/redirect/index.php">
                Open HTTP Redirect
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/crypto/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/crypto/index.php">
                Cryptography
            </a>
        </li>
        <li class="<?php echo (strpos($current_page, '/api/') !== false) ? 'active' : ''; ?>">
            <a href="<?php echo $root_url; ?>/vulnerabilities/api/index.php">
                API Service
            </a>
        </li>
    </ul>

    <div class="sidebar-security-panel">
        <h4>Lab Security Level</h4>
        <div class="level-indicator level-<?php echo $sec_level; ?>">
            <?php echo ucfirst($sec_level); ?>
        </div>
        
        <select id="security-level-select" class="security-selector">
            <option value="low" <?php echo $sec_level == 'low' ? 'selected' : ''; ?>>Low</option>
            <option value="medium" <?php echo $sec_level == 'medium' ? 'selected' : ''; ?>>Medium</option>
            <option value="high" <?php echo $sec_level == 'high' ? 'selected' : ''; ?>>High</option>
            <option value="impossible" <?php echo $sec_level == 'impossible' ? 'selected' : ''; ?>>Impossible</option>
        </select>
    </div>
</div>

<div class="main-content">
    <header class="top-header">
        <div class="header-title">
            <h1>
                <?php
                if (strpos($current_page, '/brute/') !== false) echo 'Brute Force Lab';
                elseif (strpos($current_page, '/command_injection/') !== false) echo 'Command Injection Lab';
                elseif (strpos($current_page, '/csrf/') !== false) echo 'CSRF Protection Lab';
                elseif (strpos($current_page, '/file_inclusion/') !== false) echo 'File Inclusion Lab';
                elseif (strpos($current_page, '/upload/') !== false) echo 'Insecure File Upload Lab';
                elseif (strpos($current_page, '/captcha/') !== false) echo 'Insecure CAPTCHA Lab';
                elseif (strpos($current_page, '/sqli/') !== false) echo 'SQL Injection Lab';
                elseif (strpos($current_page, '/sqli_blind/') !== false) echo 'Blind SQL Injection Lab';
                elseif (strpos($current_page, '/weak_session/') !== false) echo 'Weak Session IDs Lab';
                elseif (strpos($current_page, '/xss_dom/') !== false) echo 'DOM XSS Lab';
                elseif (strpos($current_page, '/xss/') !== false && strpos($current_page, '/xss_dom/') === false && strpos($current_page, '/xss_stored/') === false) echo 'Reflected XSS Lab';
                elseif (strpos($current_page, '/xss_stored/') !== false) echo 'Stored XSS Lab';
                elseif (strpos($current_page, '/csp/') !== false) echo 'CSP Bypass Lab';
                elseif (strpos($current_page, '/javascript/') !== false) echo 'JavaScript Attacks Lab';
                elseif (strpos($current_page, '/redirect/') !== false) echo 'Open HTTP Redirect Lab';
                elseif (strpos($current_page, '/crypto/') !== false) echo 'Cryptography Lab';
                elseif (strpos($current_page, '/api/') !== false) echo 'REST API Lab';
                else echo 'Cyber Training Portal';
                ?>
            </h1>
        </div>
        <div class="header-actions">
            <a href="<?php echo $root_url; ?>/setup.php" class="btn-cyber btn-cyber-outline">Reset Database</a>
            <a href="<?php echo $root_url; ?>/logout.php" class="btn-cyber" style="background: linear-gradient(to right, var(--error), #dc2626); box-shadow: 0 4px 12px rgba(239, 68, 68, 0.2);">Sign Out</a>
        </div>
    </header>
    <main class="content-body">
