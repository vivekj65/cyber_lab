<?php
require_once('db_connect.php');
include('includes/header.php');
include('includes/sidebar.php');

// Fetch database status
$db_configured = false;
$users_count = 0;
if ($db_selected) {
    $result = @mysqli_query($conn, "SELECT COUNT(*) as count FROM users");
    if ($result) {
        $row = mysqli_fetch_assoc($result);
        $users_count = $row['count'];
        $db_configured = true;
    }
}
?>

<div class="cyber-card">
    <h2>Welcome to Cyber Security Lab Portal</h2>
    <p>This training interface contains deliberate, simulated vulnerabilities designed to explore web application security weaknesses. Toggle security levels from the sidebar to inspect differences in source implementation.</p>
    
    <div style="margin-top: 30px;">
        <h3>Lab Environment Metrics</h3>
        
        <?php if (!$db_configured): ?>
            <div class="cyber-alert alert-warning" style="margin-top: 15px;">
                <strong>Database Setup Required:</strong> The database table is not initialized yet. Please click the button below to generate users and populate the environment database.
            </div>
            <a href="setup.php" class="btn-cyber" style="margin-top: 10px; display: inline-block;">Configure Lab Database</a>
        <?php else: ?>
            <div class="cyber-alert alert-success" style="margin-top: 15px;">
                <strong>Database Connected:</strong> Lab environment database is online and initialized with demo records.
            </div>
            
            <div style="display: flex; gap: 20px; margin-top: 20px;">
                <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px; flex: 1; text-align: center;">
                    <div style="font-size: 24px; font-weight: 700; color: var(--accent-cyan);"><?php echo $users_count; ?></div>
                    <div style="font-size: 13px; color: var(--text-muted); margin-top: 5px;">Configured Users</div>
                </div>
                <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px; flex: 1; text-align: center;">
                    <div style="font-size: 24px; font-weight: 700; color: var(--accent-purple);">17</div>
                    <div style="font-size: 13px; color: var(--text-muted); margin-top: 5px;">Active Labs</div>
                </div>
                <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px; flex: 1; text-align: center;">
                    <div style="font-size: 24px; font-weight: 700; color: var(--accent-pink);"><?php echo strtoupper(getSecurityLevel()); ?></div>
                    <div style="font-size: 13px; color: var(--text-muted); margin-top: 5px;">Current Security</div>
                </div>
            </div>
        <?php endif; ?>
    </div>

    <div style="margin-top: 40px; border-top: 1px solid var(--border-color); padding-top: 30px;">
        <h3>Vulnerability Modules Catalog</h3>
        <p style="margin-bottom: 20px;">Use the sidebar menu to navigate between 17 active vulnerability training modules:</p>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 20px;">
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px;">
                <h4 style="color: var(--accent-cyan); margin-bottom: 10px;">SQL Injection (standard & blind)</h4>
                <p style="font-size: 14px; color: var(--text-muted); line-height: 1.5;">Learn how database query interpolations expose datasets, and how blind injection maps data through delays and logic queries.</p>
            </div>
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px;">
                <h4 style="color: var(--accent-purple); margin-bottom: 10px;">Cross-Site Scripting (3 forms)</h4>
                <p style="font-size: 14px; color: var(--text-muted); line-height: 1.5;">Deconstruct DOM-based, Reflected, and Stored XSS flaws, demonstrating how unsanitized variables run scripts in browser sandboxes.</p>
            </div>
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px;">
                <h4 style="color: var(--accent-pink); margin-bottom: 10px;">Execution & Inclusions</h4>
                <p style="font-size: 14px; color: var(--text-muted); line-height: 1.5;">Test local system command injections and local/remote file inclusions (LFI/RFI) through directories.</p>
            </div>
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px;">
                <h4 style="color: #F59E0B; margin-bottom: 10px;">Uploads & CAPTCHA</h4>
                <p style="font-size: 14px; color: var(--text-muted); line-height: 1.5;">Explore checks bypasses on files uploads and bypass multi-step verification states in insecure CAPTCHA routines.</p>
            </div>
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px;">
                <h4 style="color: #EC4899; margin-bottom: 10px;">CSRF & Open Redirects</h4>
                <p style="font-size: 14px; color: var(--text-muted); line-height: 1.5;">Analyze CSRF session exploitation on password updates, and redirect user traffic to third-party endpoints.</p>
            </div>
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px;">
                <h4 style="color: #6366F1; margin-bottom: 10px;">Weak Sessions & JS Attacks</h4>
                <p style="font-size: 14px; color: var(--text-muted); line-height: 1.5;">Predict session values using sequential/timestamp cookies, and deobfuscate Javascript code to bypass validation.</p>
            </div>
            <div style="background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 20px;">
                <h4 style="color: #0D9488; margin-bottom: 10px;">API & Cryptography</h4>
                <p style="font-size: 14px; color: var(--text-muted); line-height: 1.5;">Exploit authorization flaws in REST API services, and audit insecure hashing and static AES key/IV parameters in cryptographic verification.</p>
            </div>
        </div>
    </div>
</div>

<?php include('includes/footer.php'); ?>
