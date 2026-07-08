<?php
require_once('../../db_connect.php');

$html = '';
$level = getSecurityLevel();
$executed_query = '';

if (isset($_GET['Submit']) || ($level == 'high' && isset($_COOKIE['id']))) {
    // Determine the source input ID
    if ($level == 'high') {
        $id = $_COOKIE['id'];
    } else {
        $id = $_GET['id'];
    }

    $exists = false;

    if ($level == 'low') {
        $query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
        $executed_query = $query;
        $result = mysqli_query($conn, $query);
        
        if ($result && mysqli_num_rows($result) > 0) {
            $exists = true;
        }
    } 
    elseif ($level == 'medium') {
        $id = mysqli_real_escape_string($conn, $id);
        $query = "SELECT first_name, last_name FROM users WHERE user_id = $id;";
        $executed_query = $query;
        $result = mysqli_query($conn, $query);
        
        if ($result && mysqli_num_rows($result) > 0) {
            $exists = true;
        }
    } 
    elseif ($level == 'high') {
        // Retrieve ID via cookie parameter to break simple browser scanners
        $id = mysqli_real_escape_string($conn, $id);
        $query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
        $executed_query = $query;
        $result = mysqli_query($conn, $query);
        
        if ($result && mysqli_num_rows($result) > 0) {
            $exists = true;
        }
    } 
    elseif ($level == 'impossible') {
        $query = "SELECT first_name, last_name FROM users WHERE user_id = :id;";
        $executed_query = "Prepared Statement: SELECT first_name, last_name FROM users WHERE user_id = ?;";
        
        try {
            $pdo = new PDO("mysql:host=$db_host;dbname=$db_name", $db_user, $db_pass);
            $stmt = $pdo->prepare($query);
            $stmt->bindParam(':id', $id, PDO::PARAM_INT);
            $stmt->execute();
            if ($stmt->fetch()) {
                $exists = true;
            }
        } catch (PDOException $e) {
            // Silence error to keep it blind
        }
    }

    if ($exists) {
        $html = "<p class='alert-success' style='padding: 10px; border-radius: 8px;'>User ID exists in database.</p>";
    } else {
        $html = "<p class='alert-error' style='padding: 10px; border-radius: 8px;'>User ID is missing from database.</p>";
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Blind SQL Injection Challenge</h2>
    <p>Submit a User ID. Unlike the standard SQL Injection module, error logs or table row records are never displayed. Leverage Boolean-based or Time-based injection techniques.</p>

    <?php if ($level == 'high'): ?>
        <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 20px;">
            Note: High level reads input from the <code>id</code> cookie. Submit via browser console: <code>document.cookie="id=1";</code> and reload.
        </p>
    <?php endif; ?>

    <form method="GET" action="" style="margin: 25px 0;">
        <div class="form-group" style="display: flex; gap: 10px; align-items: flex-end; margin-bottom: 0;">
            <div style="flex-grow: 1;">
                <label for="id">User ID:</label>
                <input type="text" id="id" name="id" class="form-control" placeholder="e.g. 1" <?php echo $level == 'high' ? 'disabled value="Cookie-Controlled"' : 'required'; ?>>
            </div>
            <button type="submit" name="Submit" class="btn-cyber" style="height: 45px;">Submit</button>
        </div>
    </form>

    <?php if ($html !== ''): ?>
        <div style="margin-top: 20px;"><?php echo $html; ?></div>
        
        <?php if ($executed_query !== ''): ?>
            <div style="margin-top: 15px; font-size: 13px; color: var(--text-muted);">
                Server SQL Query Template: <code style="color: var(--accent-cyan); font-family: 'Fira Code', monospace;"><?php echo htmlspecialchars($executed_query); ?></code>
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
            <h3>Blind SQLi Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Query is directly concatenated. Try checking with logical operators: <code style="color: var(--accent-cyan);">1' AND '1'='1</code> (should print ID exists) and <code style="color: var(--accent-cyan);">1' AND '1'='2</code> (should print ID missing). To extract information, trigger delays using <code style="color: var(--accent-cyan);">1' AND SLEEP(5) -- </code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Escapes quotes but lacks wrapper quotes in sql templates. Test with <code style="color: var(--accent-cyan);">1 AND SLEEP(5)</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Reads value from cookie string. Send your injection payload inside the cookie field.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Secured via PDO Prepared Statements, separating compiler states from user variables.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Blind SQLi - Low Security Level</span>
$query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
$result = mysqli_query($conn, $query);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Blind SQLi - Medium Security Level</span>
$id = mysqli_real_escape_string($conn, $id);
$query = "SELECT first_name, last_name FROM users WHERE user_id = $id;";
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Blind SQLi - High Security Level</span>
// Retrieves parameters from cookie value
$id = $_COOKIE['id'];
$id = mysqli_real_escape_string($conn, $id);
$query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Blind SQLi - Impossible Level</span>
$query = "SELECT first_name, last_name FROM users WHERE user_id = :id;";
$stmt = $pdo->prepare($query);
$stmt->bindParam(':id', $id, PDO::PARAM_INT);
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
$query = "SELECT ... WHERE user_id = '$id';";
$result = mysqli_query($conn, $query);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
$id = mysqli_real_escape_string($conn, $id);
$query = "SELECT ... WHERE user_id = $id;";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
$id = $_COOKIE['id'];
$id = mysqli_real_escape_string($conn, $id);
$query = "SELECT ... WHERE user_id = '$id';";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
$query = "SELECT ... WHERE user_id = :id;";
$stmt = $pdo->prepare($query);
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
