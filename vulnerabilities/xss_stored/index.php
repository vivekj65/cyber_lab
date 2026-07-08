<?php
require_once('../../db_connect.php');

$html = '';
$level = getSecurityLevel();
$error = '';
$msg = '';

if (isset($_POST['btnSign'])) {
    $txtName = $_POST['txtName'];
    $txtMessage = $_POST['mtxMessage'];
    
    // Trim and sanitize structure based on level
    if ($level == 'low') {
        // Direct insert
        $query = "INSERT INTO guestbook (comment, name) VALUES ('$txtMessage', '$txtName');";
        if (!mysqli_query($conn, $query)) {
            $error = "Database error: " . mysqli_error($conn);
        } else {
            $msg = "Guestbook comment added successfully!";
        }
    } 
    elseif ($level == 'medium') {
        // Simple case-sensitive script tag stripping
        $txtMessage = str_replace('<script>', '', $txtMessage);
        $txtName = mysqli_real_escape_string($conn, $txtName);
        $txtMessage = mysqli_real_escape_string($conn, $txtMessage);
        
        $query = "INSERT INTO guestbook (comment, name) VALUES ('$txtMessage', '$txtName');";
        if (!mysqli_query($conn, $query)) {
            $error = "Database error: " . mysqli_error($conn);
        } else {
            $msg = "Guestbook comment added successfully!";
        }
    } 
    elseif ($level == 'high') {
        // Regex tag stripping
        $txtMessage = preg_replace('/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $txtMessage);
        $txtName = mysqli_real_escape_string($conn, $txtName);
        $txtMessage = mysqli_real_escape_string($conn, $txtMessage);
        
        $query = "INSERT INTO guestbook (comment, name) VALUES ('$txtMessage', '$txtName');";
        if (!mysqli_query($conn, $query)) {
            $error = "Database error: " . mysqli_error($conn);
        } else {
            $msg = "Guestbook comment added successfully!";
        }
    } 
    elseif ($level == 'impossible') {
        // Fully HTML escaped
        $txtName = htmlspecialchars($txtName);
        $txtMessage = htmlspecialchars($txtMessage);
        
        try {
            $pdo = new PDO("mysql:host=$db_host;dbname=$db_name", $db_user, $db_pass);
            $query = "INSERT INTO guestbook (comment, name) VALUES (:comment, :name);";
            $stmt = $pdo->prepare($query);
            $stmt->bindParam(':comment', $txtMessage);
            $stmt->bindParam(':name', $txtName);
            $stmt->execute();
            $msg = "Guestbook comment added successfully!";
        } catch (PDOException $e) {
            $error = "Database error: " . $e->getMessage();
        }
    }
}

// Fetch comments
$comments_html = '';
$query_fetch = "SELECT comment_id, comment, name FROM guestbook ORDER BY comment_id DESC;";
$result = mysqli_query($conn, $query_fetch);
if ($result) {
    while ($row = mysqli_fetch_assoc($result)) {
        // For Low/Medium/High, output comment field raw as stored (vulnerable to stored script injection)
        // Impossible is stored escaped, or escaped on output
        $c_name = ($level == 'impossible') ? $row['name'] : $row['name'];
        $c_comment = ($level == 'impossible') ? $row['comment'] : $row['comment'];
        
        // Wait, if it wasn't escaped on storage (Low/Medium/High), we render it raw
        $comments_html .= "<div style='background: #F8FAFC; border: 1px solid var(--border-color); border-radius: 8px; padding: 15px; margin-bottom: 12px;'>
            <div style='font-size: 13px; font-weight: 700; color: var(--accent-purple); margin-bottom: 5px;'>Name: " . $c_name . "</div>
            <div style='font-size: 14px; color: var(--text-main); white-space: pre-wrap;'>" . $c_comment . "</div>
        </div>";
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Stored XSS Challenge</h2>
    <p>Sign our guestbook. The comments are saved in the database and loaded for every guest viewer. Test persistent script execution.</p>

    <?php if ($msg): ?>
        <div class="cyber-alert alert-success">
            <strong>Success:</strong> <?php echo $msg; ?>
        </div>
    <?php endif; ?>
    
    <?php if ($error): ?>
        <div class="cyber-alert alert-error">
            <strong>Error:</strong> <?php echo $error; ?>
        </div>
    <?php endif; ?>

    <form method="POST" action="" style="margin: 25px 0;">
        <div class="form-group">
            <label for="txtName">Name:</label>
            <input type="text" id="txtName" name="txtName" class="form-control" required placeholder="Your Name">
        </div>
        
        <div class="form-group">
            <label for="mtxMessage">Message:</label>
            <textarea id="mtxMessage" name="mtxMessage" class="form-control" rows="3" required placeholder="Write a comment..."></textarea>
        </div>
        
        <button type="submit" name="btnSign" class="btn-cyber">Sign Guestbook</button>
    </form>
    
    <div style="margin-top: 30px;">
        <h3>Guestbook Comments</h3>
        <div style="margin-top: 15px; max-height: 400px; overflow-y: auto;">
            <?php echo $comments_html ? $comments_html : '<p style="color: var(--text-muted);">No comments yet.</p>'; ?>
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
            <h3>Stored XSS Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Directly inserts the comment into the database and echoes it back. Try injecting `<script>alert(document.cookie)</script>` or Event handlers.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Case-sensitive script tag stripping is active. Bypass this via nested tags like `<scr<script>ipt>alert(1)</script>` or alternative HTML tags.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Active regex blocking strips script elements. Bypassed using image or body events: `<img src=x onerror=alert(1)>`.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Strictly escapes input data with `htmlspecialchars()` before inserting it via parameterized PDO statements.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Stored XSS - Low Security Level</span>
$query = "INSERT INTO guestbook (comment, name) VALUES ('$txtMessage', '$txtName');";
$result = mysqli_query($conn, $query);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Stored XSS - Medium Security Level</span>
$txtMessage = str_replace('<script>', '', $txtMessage);
$query = "INSERT INTO guestbook (comment, name) VALUES ('$txtMessage', '$txtName');";
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Stored XSS - High Security Level</span>
$txtMessage = preg_replace('/&lt;(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $txtMessage);
$query = "INSERT INTO guestbook (comment, name) VALUES ('$txtMessage', '$txtName');";
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Stored XSS - Impossible Level</span>
$txtName = htmlspecialchars($txtName);
$txtMessage = htmlspecialchars($txtMessage);
$stmt = $pdo->prepare("INSERT INTO guestbook (comment, name) VALUES (:comment, :name);");
                </pre>
            </div>
        </div>

        <div id="tab-code-compare" class="tab-pane">
            <div class="code-compare-grid">
                <div class="compare-box">
                    <h4>Low Level</h4>
                    <div class="code-panel">
                        <pre>
$query = "INSERT INTO guestbook (comment, name) VALUES ('$comment', '$name');";
$result = mysqli_query($conn, $query);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
$comment = str_replace('&lt;script&gt;', '', $comment);
$query = "INSERT INTO guestbook (comment, name) VALUES ('$comment', '$name');";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
$comment = preg_replace('/&lt;.*s.*c.*r.*i.*p.*t/i', '', $comment);
$query = "INSERT INTO guestbook (comment, name) VALUES ('$comment', '$name');";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
$comment = htmlspecialchars($comment);
$stmt = $pdo->prepare("INSERT INTO guestbook VALUES (:comment, :name)");
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
