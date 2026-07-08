<?php
require_once('../../db_connect.php');

$level = getSecurityLevel();

// API Request Router
if (isset($_GET['api']) && $_GET['api'] == '1') {
    header('Content-Type: application/json');
    $id = isset($_GET['id']) ? $_GET['id'] : '';
    
    $response = array();
    $auth_passed = false;
    
    if ($level == 'low') {
        // Low: No auth check
        $auth_passed = true;
    } 
    elseif ($level == 'medium') {
        // Medium: Checks base64 encoded API token in header X-API-Token
        $headers = apache_request_headers();
        $token = isset($headers['X-API-Token']) ? $headers['X-API-Token'] : '';
        
        // YWRtaW4= is base64 of 'admin'
        if ($token === 'YWRtaW4=') {
            $auth_passed = true;
        }
    } 
    elseif ($level == 'high') {
        // High: Checks standard session cookie (Vulnerable to CSRF or Session Hijacking)
        if (isset($_SESSION['authenticated']) && $_SESSION['authenticated'] === true) {
            $auth_passed = true;
        }
    } 
    elseif ($level == 'impossible') {
        // Impossible: Requires cryptographic JWT (JSON Web Token) or Anti-CSRF token check
        $headers = apache_request_headers();
        $token = isset($headers['X-API-Token']) ? $headers['X-API-Token'] : '';
        
        // Simple token matching against a secure hash of session
        if ($token === hash('sha256', session_id() . "secure_salt")) {
            $auth_passed = true;
        }
    }
    
    if ($auth_passed) {
        // Fetch user data (vulnerable to SQLi in Low/Med/High if direct interpolation, PDO for impossible)
        if ($level == 'impossible') {
            try {
                $pdo = new PDO("mysql:host=$db_host;dbname=$db_name", $db_user, $db_pass);
                $stmt = $pdo->prepare("SELECT first_name, last_name, user FROM users WHERE user_id = :id;");
                $stmt->bindParam(':id', $id, PDO::PARAM_INT);
                $stmt->execute();
                $row = $stmt->fetch(PDO::FETCH_ASSOC);
                if ($row) {
                    $response = array("status" => "success", "data" => $row);
                } else {
                    $response = array("status" => "error", "message" => "User not found.");
                }
            } catch (PDOException $e) {
                $response = array("status" => "error", "message" => "Database error.");
            }
        } else {
            $query = "SELECT first_name, last_name, user FROM users WHERE user_id = '$id';";
            $result = mysqli_query($conn, $query);
            if ($result && mysqli_num_rows($result) > 0) {
                $row = mysqli_fetch_assoc($result);
                $response = array("status" => "success", "data" => $row);
            } else {
                $response = array("status" => "error", "message" => "User not found.");
            }
        }
    } else {
        $response = array("status" => "error", "message" => "Authentication failed. Unauthorized API request.");
    }
    
    echo json_encode($response);
    exit;
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>REST API Challenge</h2>
    <p>Fetch account details dynamically using AJAX queries. Inspect network logs and attempt token bypasses across security levels.</p>

    <div style="margin: 25px 0;">
        <div class="form-group" style="display: flex; gap: 10px; align-items: flex-end; margin-bottom: 0;">
            <div style="flex-grow: 1;">
                <label for="id">Query User ID via API:</label>
                <input type="text" id="id" class="form-control" placeholder="e.g. 1" required>
            </div>
            <button type="button" id="btn-fetch" class="btn-cyber" style="height: 45px;">Call API</button>
        </div>
    </div>

    <div class="cyber-alert alert-success" style="flex-direction: column; align-items: flex-start; max-height: 250px; overflow-y: auto;">
        <strong>JSON Response:</strong>
        <pre id="api-output" style="font-family: 'Fira Code', monospace; font-size: 13px; margin: 10px 0; white-space: pre-wrap;">Click "Call API" to query data.</pre>
    </div>
</div>

<script>
    document.getElementById("btn-fetch").addEventListener("click", function() {
        var id = document.getElementById("id").value;
        var output = document.getElementById("api-output");
        
        var level = "<?php echo $level; ?>";
        var headers = {};
        
        if (level === 'medium') {
            // Include weak base64 token YWRtaW4=
            headers['X-API-Token'] = 'YWRtaW4=';
        } 
        else if (level === 'impossible') {
            // Include secure session token
            // Normally fetched via login handshakes
            // Simulated here:
            headers['X-API-Token'] = '<?php echo hash('sha256', session_id() . "secure_salt"); ?>';
        }
        
        fetch('?api=1&id=' + encodeURIComponent(id), {
            method: 'GET',
            headers: headers
        })
        .then(response => response.json())
        .then(data => {
            output.textContent = JSON.stringify(data, null, 4);
        })
        .catch(error => {
            output.textContent = "Error fetching API content.";
        });
    });
</script>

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
            <h3>API Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> The REST API endpoint does not perform any authorization check. Query parameters are passed directly: <code style="color: var(--accent-cyan);">?api=1&id=1</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Verifies API key in headers. The key is simply base64 encoded username: <code style="color: var(--accent-cyan);">X-API-Token: YWRtaW4=</code>.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Checks standard session cookies, but does not use anti-CSRF measures. Can be queried by attackers if the victim's session cookie is sent automatically.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Secured via parameterized statements and dynamically generated cryptographic keys checking access scopes.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// API - Low Security Level</span>
// Trusts parameter id raw
$query = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// API - Medium Level</span>
$headers = apache_request_headers();
if ($headers['X-API-Token'] === 'YWRtaW4=') {
    // Authorized
}
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// API - High Level</span>
if (isset($_SESSION['authenticated'])) {
    // Trusts cookies automatically (CSRF Vulnerable)
}
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// API - Impossible Level</span>
$expected = hash('sha256', session_id() . "secure_salt");
if ($headers['X-API-Token'] === $expected) {
    // Parameterized PDO query check...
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
// No checks
$query = "SELECT ... WHERE user_id = '$id'";
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
if ($headers['X-API-Token'] == 'YWRtaW4=') {
    // Allow
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
if (isset($_SESSION['auth'])) {
    // Allow
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
if ($token === secure_hmac_hash) {
    // pdo query execute
}
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
