<?php
require_once('db_connect.php');

$error = '';
$message = '';
$level = getSecurityLevel();

// Handle login security level toggle from the login page
if (isset($_POST['security_level'])) {
    $new_level = strtolower($_POST['security_level']);
    if (in_array($new_level, ['low', 'medium', 'high', 'impossible'])) {
        $_SESSION['security_level'] = $new_level;
        $level = $new_level;
    }
}

// Generate tokens for High and Impossible
if (!isset($_SESSION['login_token_high'])) {
    $_SESSION['login_token_high'] = md5(uniqid(rand(), true));
}
if (!isset($_SESSION['login_token_impossible'])) {
    $_SESSION['login_token_impossible'] = bin2hex(random_bytes(32));
}

// Track login failures in session
if (!isset($_SESSION['login_attempts'])) {
    $_SESSION['login_attempts'] = 0;
}

if (isset($_POST['Login'])) {
    $username = $_POST['username'];
    $password = $_POST['password'];
    $password_md5 = md5($password);
    
    $login_success = false;
    
    if ($level == 'low') {
        // SQL Injection vulnerable login
        // Exploit payload: admin' -- 
        $query = "SELECT * FROM users WHERE user = '$username' AND password = '$password_md5';";
        $result = @mysqli_query($conn, $query);
        
        if ($result && mysqli_num_rows($result) > 0) {
            $row = mysqli_fetch_assoc($result);
            $login_success = true;
            $logged_user = $row['user'];
        } else {
            $error = "Invalid username or password.";
        }
    } 
    elseif ($level == 'medium') {
        // escapes inputs, but sleeps on failure to protect against brute forcing
        $username = mysqli_real_escape_string($conn, $username);
        $password_md5 = mysqli_real_escape_string($conn, $password_md5);
        
        $query = "SELECT * FROM users WHERE user = '$username' AND password = '$password_md5';";
        $result = @mysqli_query($conn, $query);
        
        if ($result && mysqli_num_rows($result) > 0) {
            $row = mysqli_fetch_assoc($result);
            $login_success = true;
            $logged_user = $row['user'];
        } else {
            sleep(2); // delay brute forcing
            $error = "Invalid username or password.";
        }
    } 
    elseif ($level == 'high') {
        // Requires CSRF token, locks account after 3 failures
        $token = isset($_POST['user_token']) ? $_POST['user_token'] : '';
        
        if ($token !== $_SESSION['login_token_high']) {
            $error = "CSRF Token validation failed.";
        } elseif ($_SESSION['login_attempts'] >= 3) {
            $error = "Account locked out. Too many failed attempts. Run setup.php to reset database/session.";
        } else {
            $username = mysqli_real_escape_string($conn, $username);
            $password_md5 = mysqli_real_escape_string($conn, $password_md5);
            
            $query = "SELECT * FROM users WHERE user = '$username' AND password = '$password_md5';";
            $result = @mysqli_query($conn, $query);
            
            if ($result && mysqli_num_rows($result) > 0) {
                $row = mysqli_fetch_assoc($result);
                $login_success = true;
                $logged_user = $row['user'];
                $_SESSION['login_attempts'] = 0; // reset
            } else {
                $_SESSION['login_attempts']++;
                $error = "Invalid username or password. (" . (3 - $_SESSION['login_attempts']) . " attempts remaining)";
            }
        }
        // Regenerate token
        $_SESSION['login_token_high'] = md5(uniqid(rand(), true));
    } 
    elseif ($level == 'impossible') {
        // Secure PDO authentication, secure CSRF check, rate limiting, and lockouts
        $token = isset($_POST['user_token']) ? $_POST['user_token'] : '';
        
        if ($token !== $_SESSION['login_token_impossible']) {
            $error = "CSRF Token validation failed.";
        } elseif ($_SESSION['login_attempts'] >= 3) {
            $error = "Account locked out. Too many failed attempts. Re-initialize database to unlock.";
        } else {
            try {
                $pdo = new PDO("mysql:host=$db_host;dbname=$db_name", $db_user, $db_pass);
                $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
                
                $query = "SELECT * FROM users WHERE user = :user LIMIT 1;";
                $stmt = $pdo->prepare($query);
                $stmt->bindParam(':user', $username);
                $stmt->execute();
                
                $row = $stmt->fetch(PDO::FETCH_ASSOC);
                
                if ($row && $row['password'] === $password_md5) {
                    $login_success = true;
                    $logged_user = $row['user'];
                    $_SESSION['login_attempts'] = 0;
                } else {
                    $_SESSION['login_attempts']++;
                    sleep(1); // brief delay
                    $error = "Invalid username or password. (" . (3 - $_SESSION['login_attempts']) . " attempts remaining)";
                }
            } catch (PDOException $e) {
                $error = "Database Error: " . $e->getMessage();
            }
        }
        // Regenerate token
        $_SESSION['login_token_impossible'] = bin2hex(random_bytes(32));
    }
    
    if ($login_success) {
        $_SESSION['authenticated'] = true;
        $_SESSION['username'] = $logged_user;
        header("Location: index.php");
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Login - Cyber Lab Portal</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;800&family=Fira+Code:wght@400;600&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-dark: #F8FAFC;
            --card-bg: #FFFFFF;
            --accent-purple: #6366F1;
            --accent-cyan: #0D9488;
            --text-main: #1E293B;
            --text-muted: #64748B;
            --border-color: #E2E8F0;
            --error: #EF4444;
        }

        body {
            background-color: var(--bg-dark);
            color: var(--text-main);
            font-family: 'Outfit', sans-serif;
            margin: 0;
            padding: 0;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
        }

        .login-container {
            background: var(--card-bg);
            border: 1px solid var(--border-color);
            box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.05), 0 8px 10px -6px rgba(0, 0, 0, 0.05);
            border-radius: 16px;
            padding: 40px;
            max-width: 420px;
            width: 90%;
        }

        h2 {
            font-weight: 800;
            background: linear-gradient(to right, var(--accent-cyan), var(--accent-purple));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 20px;
            text-transform: uppercase;
            letter-spacing: 1px;
            text-align: center;
        }

        p.subtitle {
            color: var(--text-muted);
            text-align: center;
            margin-bottom: 30px;
            font-size: 14px;
        }

        .form-group {
            margin-bottom: 20px;
        }

        .form-group label {
            display: block;
            font-size: 14px;
            color: var(--text-muted);
            margin-bottom: 8px;
            font-weight: 600;
        }

        .form-control {
            width: 100%;
            background: #F8FAFC;
            border: 1px solid var(--border-color);
            padding: 12px 16px;
            border-radius: 10px;
            color: var(--text-main);
            font-family: inherit;
            font-size: 15px;
            box-sizing: border-box;
            transition: all 0.3s;
        }

        .form-control:focus {
            background: #FFFFFF;
            border-color: var(--accent-purple);
            outline: none;
            box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.15);
        }

        .alert-error {
            background-color: rgba(239, 68, 68, 0.08);
            border: 1px solid var(--error);
            color: var(--error);
            padding: 12px;
            border-radius: 8px;
            margin-bottom: 20px;
            font-size: 14px;
            font-weight: 500;
        }

        .btn-submit {
            width: 100%;
            background: linear-gradient(to right, var(--accent-purple), #4F46E5);
            color: white;
            border: none;
            padding: 12px;
            font-size: 16px;
            font-weight: 600;
            border-radius: 10px;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 4px 12px rgba(99, 102, 241, 0.2);
            text-transform: uppercase;
            letter-spacing: 1px;
            box-sizing: border-box;
        }

        .btn-submit:hover {
            transform: translateY(-1px);
            box-shadow: 0 6px 16px rgba(99, 102, 241, 0.3);
            filter: brightness(1.05);
        }

        .level-panel {
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid var(--border-color);
            text-align: center;
        }

        .level-panel label {
            font-size: 13px;
            color: var(--text-muted);
            font-weight: 600;
            display: block;
            margin-bottom: 10px;
        }

        .btn-level {
            background: transparent;
            border: 1px solid var(--border-color);
            color: var(--text-muted);
            padding: 6px 12px;
            font-size: 12px;
            font-weight: 600;
            border-radius: 6px;
            cursor: pointer;
            margin: 0 2px;
            transition: all 0.3s;
        }

        .btn-level:hover {
            border-color: var(--accent-purple);
            color: var(--accent-purple);
        }

        .btn-level.active {
            background: rgba(99, 102, 241, 0.1);
            border-color: var(--accent-purple);
            color: var(--accent-purple);
        }
    </style>
</head>
<body>

<div class="login-container">
    <h2>Cyber Security Portal</h2>
    <p class="subtitle">Authentication required to access laboratory modules.</p>

    <?php if ($error): ?>
        <div class="alert-error"><?php echo htmlspecialchars($error); ?></div>
    <?php endif; ?>

    <form method="POST" action="">
        <div class="form-group">
            <label for="username">Username:</label>
            <input type="text" id="username" name="username" class="form-control" placeholder="e.g. admin" required autocomplete="off">
        </div>
        
        <div class="form-group">
            <label for="password">Password:</label>
            <input type="password" id="password" name="password" class="form-control" placeholder="••••••••" required autocomplete="off">
        </div>

        <?php if ($level == 'high'): ?>
            <input type="hidden" name="user_token" value="<?php echo $_SESSION['login_token_high']; ?>">
        <?php elseif ($level == 'impossible'): ?>
            <input type="hidden" name="user_token" value="<?php echo $_SESSION['login_token_impossible']; ?>">
        <?php endif; ?>

        <button type="submit" name="Login" class="btn-submit">Sign In</button>
    </form>

    <div class="level-panel">
        <label>Active Security Level: <span style="text-transform: uppercase; color: var(--accent-cyan);"><?php echo $level; ?></span></label>
        <form method="POST" action="" style="display: flex; justify-content: center;">
            <button type="submit" name="security_level" value="low" class="btn-level <?php echo $level == 'low' ? 'active' : ''; ?>">Low</button>
            <button type="submit" name="security_level" value="medium" class="btn-level <?php echo $level == 'medium' ? 'active' : ''; ?>">Medium</button>
            <button type="submit" name="security_level" value="high" class="btn-level <?php echo $level == 'high' ? 'active' : ''; ?>">High</button>
            <button type="submit" name="security_level" value="impossible" class="btn-level <?php echo $level == 'impossible' ? 'active' : ''; ?>">Impossible</button>
        </form>
    </div>
</div>

</body>
</html>
