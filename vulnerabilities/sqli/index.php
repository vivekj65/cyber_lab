<?php
require_once('../../db_connect.php');

$html = '';

if (isset($_GET['Submit'])) {
    $id = $_GET['id'];
    $level = getSecurityLevel();

    if ($level == 'low') {
        // Vulnerable to SQL injection (direct input concatenation)
        $query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
        
        // Log query internally so it can be shown to the user on execution
        $executed_query = $query;
        $result = mysqli_query($conn, $query);

        if ($result) {
            while ($row = mysqli_fetch_assoc($result)) {
                $html .= "<p>ID: {$id}<br />First name: {$row['first_name']}<br />Surname: {$row['last_name']}</p>";
            }
        } else {
            $html .= '<pre style="color: var(--error);">' . mysqli_error($conn) . '</pre>';
        }
    } 
    elseif ($level == 'medium') {
        // SQL injection: uses mysqli_real_escape_string to block quotes, 
        // but parameters are not wrapped in quotes in the query, allowing bypass
        $id = mysqli_real_escape_string($conn, $id);
        $query = "SELECT first_name, last_name FROM users WHERE user_id = $id;";
        
        $executed_query = $query;
        $result = mysqli_query($conn, $query);

        if ($result) {
            while ($row = mysqli_fetch_assoc($result)) {
                $html .= "<p>ID: {$id}<br />First name: {$row['first_name']}<br />Surname: {$row['last_name']}</p>";
            }
        } else {
            $html .= '<pre style="color: var(--error);">' . mysqli_error($conn) . '</pre>';
        }
    } 
    elseif ($level == 'high') {
        // Case-sensitive filters for SQL keywords
        $id = str_replace('UNION', '', $id);
        $id = str_replace('SELECT', '', $id);
        $id = mysqli_real_escape_string($conn, $id);
        
        $query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
        $executed_query = $query;
        $result = mysqli_query($conn, $query);

        if ($result) {
            while ($row = mysqli_fetch_assoc($result)) {
                $html .= "<p>ID: {$id}<br />First name: {$row['first_name']}<br />Surname: {$row['last_name']}</p>";
            }
        } else {
            $html .= '<pre style="color: var(--error);">' . mysqli_error($conn) . '</pre>';
        }
    } 
    elseif ($level == 'impossible') {
        // Securely parameterized PDO Query
        $query = "SELECT first_name, last_name FROM users WHERE user_id = :id;";
        $executed_query = "Prepared Statement: SELECT first_name, last_name FROM users WHERE user_id = ?;";
        
        try {
            $pdo = new PDO("mysql:host=$db_host;dbname=$db_name", $db_user, $db_pass);
            $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            
            $stmt = $pdo->prepare($query);
            $stmt->bindParam(':id', $id, PDO::PARAM_INT);
            $stmt->execute();
            
            $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
            if ($results) {
                foreach ($results as $row) {
                    $html .= "<p>ID: " . htmlspecialchars($id) . "<br />First name: " . htmlspecialchars($row['first_name']) . "<br />Surname: " . htmlspecialchars($row['last_name']) . "</p>";
                }
            } else {
                $html .= "<p>No user found with ID: " . htmlspecialchars($id) . "</p>";
            }
        } catch (PDOException $e) {
            $html .= '<pre style="color: var(--error);">' . htmlspecialchars($e->getMessage()) . '</pre>';
        }
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>SQL Injection Challenge</h2>
    <p>Input a User ID to search the database. Toggle the security levels from the sidebar and look at the source code to analyze the protection controls.</p>

    <form method="GET" action="" style="margin: 25px 0;">
        <div class="form-group" style="display: flex; gap: 10px; align-items: flex-end; margin-bottom: 0;">
            <div style="flex-grow: 1;">
                <label for="id">User ID:</label>
                <input type="text" id="id" name="id" class="form-control" placeholder="e.g. 1" required>
            </div>
            <button type="submit" name="Submit" class="btn-cyber" style="height: 45px;">Search</button>
        </div>
    </form>

    <?php if ($html !== ''): ?>
        <div class="cyber-alert alert-success" style="flex-direction: column; align-items: flex-start;">
            <strong style="margin-bottom: 5px;">Result:</strong>
            <div><?php echo $html; ?></div>
        </div>
        
        <?php if (isset($executed_query)): ?>
            <div style="margin-top: 15px; font-size: 13px; color: var(--text-muted);">
                Raw Query Executed: <code style="color: var(--accent-cyan); font-family: 'Fira Code', monospace;"><?php echo htmlspecialchars($executed_query); ?></code>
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
            <h3>SQL Injection Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> The user input is concatenated directly into the query template string. Input <code style="color: var(--accent-cyan);">1' OR '1'='1</code> or use a UNION injection to dump table definitions.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Quotes are escaped, but the query uses numeric parameters without wrapper quotes. This means spaces can bypass escaping (e.g. input <code style="color: var(--accent-cyan);">1 UNION SELECT user, password FROM users</code>).
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Standard keyword filters strip `UNION` and `SELECT` case-sensitively. Bypass this by using mixed casing like <code style="color: var(--accent-cyan);">uNiOn SeLeCt</code> or double nesting strings.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Secured via PDO Prepared Statements. Input variables are bound separately from query compilation, rendering SQL injection impossible.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// SQL Injection - Low Security Level</span>
$query = "SELECT first_name, last_name FROM users WHERE user_id = '" . $id . "';";
$result = mysqli_query($conn, $query);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// SQL Injection - Medium Security Level</span>
// Escapes quotes, but numeric query field lacks wrapping quotes
$id = mysqli_real_escape_string($conn, $id);
$query = "SELECT first_name, last_name FROM users WHERE user_id = " . $id . ";";
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// SQL Injection - High Security Level</span>
// Strips keywords case-sensitively, but case mixed bypasses this
$id = str_replace('UNION', '', $id);
$id = str_replace('SELECT', '', $id);
$id = mysqli_real_escape_string($conn, $id);
$query = "SELECT first_name, last_name FROM users WHERE user_id = '" . $id . "';";
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// SQL Injection - Impossible Level</span>
// Uses PDO Prepared Statements to parameterize queries safely
$query = "SELECT first_name, last_name FROM users WHERE user_id = :id;";
$stmt = $pdo->prepare($query);
$stmt->bindParam(':id', $id, PDO::PARAM_INT);
$stmt->execute();
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// SQL Injection - Low Security</span>
$query = "SELECT first_name... WHERE user_id = '" . $id . "';";
$result = mysqli_query($conn, $query);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// SQL Injection - Medium Security</span>
$id = mysqli_real_escape_string($conn, $id);
$query = "SELECT first_name... WHERE user_id = " . $id . ";";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// SQL Injection - High Security</span>
$id = str_replace('UNION', '', $id);
$id = str_replace('SELECT', '', $id);
$id = mysqli_real_escape_string($conn, $id);
$query = "SELECT first_name... WHERE user_id = '" . $id . "';";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// SQL Injection - Impossible</span>
$query = "SELECT first_name... WHERE user_id = :id;";
$stmt = $pdo->prepare($query);
$stmt->bindParam(':id', $id, PDO::PARAM_INT);
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
