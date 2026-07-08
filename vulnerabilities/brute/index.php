<?php
require_once('../../db_connect.php');

$html = '';
$level = getSecurityLevel();

// Generate tokens for High and Impossible
if (!isset($_SESSION['brute_token_high'])) {
    $_SESSION['brute_token_high'] = md5(uniqid(rand(), true));
}
if (!isset($_SESSION['brute_token_impossible'])) {
    $_SESSION['brute_token_impossible'] = bin2hex(random_bytes(32));
}

if (!isset($_SESSION['brute_attempts'])) {
    $_SESSION['brute_attempts'] = 0;
}

if (isset($_GET['Login'])) {
    $user = $_GET['username'];
    $pass = $_GET['password'];
    $pass_md5 = md5($pass);
    
    $success = false;

    if ($level == 'low') {
        // Direct query (vulnerable to SQLi and Brute Force)
        $query = "SELECT * FROM users WHERE user = '$user' AND password = '$pass_md5';";
        $result = mysqli_query($conn, $query);
        
        if ($result && mysqli_num_rows($result) > 0) {
            $row = mysqli_fetch_assoc($result);
            $success = true;
            $html = "<p class='alert-success' style='padding:10px; border-radius:5px;'>Welcome back, " . htmlspecialchars($row['first_name']) . "!</p>";
        } else {
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Username and/or password incorrect.</p>";
        }
    } 
    elseif ($level == 'medium') {
        // Sanitized, but has sleep delay on failure
        $user = mysqli_real_escape_string($conn, $user);
        $pass_md5 = mysqli_real_escape_string($conn, $pass_md5);
        $query = "SELECT * FROM users WHERE user = '$user' AND password = '$pass_md5';";
        $result = mysqli_query($conn, $query);
        
        if ($result && mysqli_num_rows($result) > 0) {
            $row = mysqli_fetch_assoc($result);
            $success = true;
            $html = "<p class='alert-success' style='padding:10px; border-radius:5px;'>Welcome back, " . htmlspecialchars($row['first_name']) . "!</p>";
        } else {
            sleep(2); // Anti-brute force delay
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Username and/or password incorrect.</p>";
        }
    } 
    elseif ($level == 'high') {
        // Anti-CSRF token check, and delay on failure
        $token = isset($_GET['user_token']) ? $_GET['user_token'] : '';
        if ($token !== $_SESSION['brute_token_high']) {
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>CSRF Token check failed.</p>";
        } else {
            $user = mysqli_real_escape_string($conn, $user);
            $pass_md5 = mysqli_real_escape_string($conn, $pass_md5);
            $query = "SELECT * FROM users WHERE user = '$user' AND password = '$pass_md5';";
            $result = mysqli_query($conn, $query);
            
            if ($result && mysqli_num_rows($result) > 0) {
                $row = mysqli_fetch_assoc($result);
                $success = true;
                $html = "<p class='alert-success' style='padding:10px; border-radius:5px;'>Welcome back, " . htmlspecialchars($row['first_name']) . "!</p>";
            } else {
                sleep(3); // Stronger delay
                $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Username and/or password incorrect.</p>";
            }
        }
        $_SESSION['brute_token_high'] = md5(uniqid(rand(), true));
    } 
    elseif ($level == 'impossible') {
        // Parameterized query, token check, lockout after 5 attempts
        $token = isset($_GET['user_token']) ? $_GET['user_token'] : '';
        
        if ($token !== $_SESSION['brute_token_impossible']) {
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>CSRF Token check failed.</p>";
        } elseif ($_SESSION['brute_attempts'] >= 5) {
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Account locked. Too many failed attempts.</p>";
        } else {
            try {
                $pdo = new PDO("mysql:host=$db_host;dbname=$db_name", $db_user, $db_pass);
                $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
                
                $query = "SELECT * FROM users WHERE user = :user LIMIT 1;";
                $stmt = $pdo->prepare($query);
                $stmt->bindParam(':user', $user);
                $stmt->execute();
                
                $row = $stmt->fetch(PDO::FETCH_ASSOC);
                
                if ($row && $row['password'] === $pass_md5) {
                    $success = true;
                    $_SESSION['brute_attempts'] = 0;
                    $html = "<p class='alert-success' style='padding:10px; border-radius:5px;'>Welcome back, " . htmlspecialchars($row['first_name']) . "!</p>";
                } else {
                    $_SESSION['brute_attempts']++;
                    sleep(2);
                    $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Username and/or password incorrect. (" . (5 - $_SESSION['brute_attempts']) . " attempts left)</p>";
                }
            } catch (PDOException $e) {
                $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Database error: " . htmlspecialchars($e->getMessage()) . "</p>";
            }
        }
        $_SESSION['brute_token_impossible'] = bin2hex(random_bytes(32));
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Brute Force Challenge</h2>
    <p>Perform a password dictionary attack against this login form. Compare security measures across levels.</p>

    <form method="GET" action="" style="margin: 25px 0;">
        <div class="form-group">
            <label for="username">Username:</label>
            <input type="text" id="username" name="username" class="form-control" placeholder="e.g. admin" required>
        </div>
        
        <div class="form-group">
            <label for="password">Password:</label>
            <input type="password" id="password" name="password" class="form-control" placeholder="••••••••" required>
        </div>

        <?php if ($level == 'high'): ?>
            <input type="hidden" name="user_token" value="<?php echo $_SESSION['brute_token_high']; ?>">
        <?php elseif ($level == 'impossible'): ?>
            <input type="hidden" name="user_token" value="<?php echo $_SESSION['brute_token_impossible']; ?>">
        <?php endif; ?>

        <button type="submit" name="Login" value="Login" class="btn-cyber">Login</button>
    </form>

    <?php if ($html !== ''): ?>
        <div style="margin-top: 20px;"><?php echo $html; ?></div>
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
            <h3>Brute Force Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Directly queries the database without delays or validation token locks. Use hydra, burpsuite intruder, or custom scripts to query.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Sleeps 2 seconds on authentication failure, making high-speed dictionary brute force much slower.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Adds a validation token parameter. You must fetch and submit a fresh anti-CSRF token per login attempt (e.g. using macro scripts in Burp Suite).
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Secured via parameterized statements, account lockout counters, and delay checking.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Brute Force - Low Security Level</span>
$query = "SELECT * FROM users WHERE user = '$user' AND password = '$pass_md5';";
$result = mysqli_query($conn, $query);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Brute Force - Medium Security Level</span>
$user = mysqli_real_escape_string($conn, $user);
// ...
if (mysqli_num_rows($result) == 0) {
    sleep(2); // Delay on fail
}
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Brute Force - High Security Level</span>
if ($token === $_SESSION['brute_token_high']) {
    // Escapes inputs
    // sleep(3) on failed login
}
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// Brute Force - Impossible Level</span>
// Uses secure PDO prepare binds
// Lockout attempts tracked and checked
if ($_SESSION['brute_attempts'] >= 5) {
    // Block authentication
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
$query = "SELECT * FROM users WHERE user = '$user' AND password = '$pass';";
$result = mysqli_query($conn, $query);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
$user = mysqli_real_escape_string($conn, $user);
// failed: sleep(2);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
if ($token === $_SESSION['token']) {
    // escapes; failed: sleep(3);
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
if ($attempts >= 5) { return locked; }
$stmt = $pdo->prepare("SELECT...");
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
