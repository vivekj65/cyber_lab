<?php
require_once('db_connect.php');

$message = '';
$error = '';

if (isset($_POST['setup_db'])) {
    // Drop existing database if exists
    $sql_drop = "DROP DATABASE IF EXISTS `$db_name`";
    if (mysqli_query($conn, $sql_drop)) {
        // Create database
        $sql_create = "CREATE DATABASE `$db_name`";
        if (mysqli_query($conn, $sql_create)) {
            mysqli_select_db($conn, $db_name);
            
            // Create users table
            $create_users_table = "CREATE TABLE users (
                user_id INT NOT NULL AUTO_INCREMENT,
                first_name VARCHAR(100),
                last_name VARCHAR(100),
                user VARCHAR(100),
                password VARCHAR(100),
                avatar VARCHAR(255),
                PRIMARY KEY (user_id)
            )";
            
            mysqli_query($conn, $create_users_table);
            
            // Insert default data (passwords hashed using MD5 or SHA256 for teaching/testing)
            // Admin has MD5 of 'password' -> 5f4dcc3b5aa765d61d8327deb882cf99
            // Others have basic hashes or plain text to demonstrate injection/cracking
            $insert_users = "INSERT INTO users (first_name, last_name, user, password, avatar) VALUES
                ('Admin', 'Administrator', 'admin', '5f4dcc3b5aa765d61d8327deb882cf99', 'avatar_admin.png'),
                ('Gordon', 'Brown', 'gordonb', 'e99a18c428cb38d5f260853678922e03', 'avatar_gordon.png'),
                ('Hackme', 'User', 'hackme', '81dc9bdb52d04dc20036dbd8313ed055', 'avatar_hackme.png'),
                ('Pablo', 'Escobar', 'pablo', '098f6bcd4621d373cade4e832627b4f6', 'avatar_pablo.png')";
            
            mysqli_query($conn, $insert_users);
            
            // Create guestbook table for future XSS persistency extension or other demo features
            $create_guestbook_table = "CREATE TABLE guestbook (
                comment_id INT NOT NULL AUTO_INCREMENT,
                comment VARCHAR(300),
                name VARCHAR(100),
                PRIMARY KEY (comment_id)
            )";
            mysqli_query($conn, $create_guestbook_table);
            
            $insert_guestbook = "INSERT INTO guestbook (comment, name) VALUES 
                ('Welcome to the Cyber Security Lab Portal!', 'System Admin'),
                ('Try scanning this database or finding SQL injections!', 'Security Auditor')";
            mysqli_query($conn, $insert_guestbook);

            $message = "Database successfully created/reset! Lab environment is ready.";
            
            // Force reconnect so select db works on refresh
            $db_selected = true;
        } else {
            $error = "Error creating database: " . mysqli_error($conn);
        }
    } else {
        $error = "Error resetting database: " . mysqli_error($conn);
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Database Setup & Reset - Cyber Lab</title>
    <!-- Include premium font & design setup -->
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;800&family=Fira+Code:wght@400;600&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-dark: #F8FAFC;
            --card-bg: #FFFFFF;
            --accent-purple: #6366F1;
            --accent-cyan: #0D9488;
            --text-main: #1E293B;
            --text-muted: #64748B;
            --success: #10B981;
            --error: #EF4444;
            --border-color: #E2E8F0;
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

        .setup-container {
            background: var(--card-bg);
            border: 1px solid var(--border-color);
            box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.05), 0 8px 10px -6px rgba(0, 0, 0, 0.05);
            border-radius: 16px;
            padding: 40px;
            max-width: 500px;
            width: 90%;
            text-align: center;
        }

        h1 {
            font-weight: 800;
            background: linear-gradient(to right, var(--accent-cyan), var(--accent-purple));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 10px;
            text-transform: uppercase;
            letter-spacing: 2px;
        }

        p {
            color: var(--text-muted);
            line-height: 1.6;
        }

        .status-box {
            padding: 15px;
            border-radius: 8px;
            margin: 20px 0;
            font-size: 14px;
            border: 1px solid var(--border-color);
        }

        .status-box.success {
            background-color: rgba(16, 185, 129, 0.08);
            border-color: var(--success);
            color: var(--success);
        }

        .status-box.error {
            background-color: rgba(239, 68, 68, 0.08);
            border-color: var(--error);
            color: var(--error);
        }

        .db-status {
            font-size: 14px;
            font-weight: 600;
            margin-bottom: 25px;
        }

        .btn-submit {
            background: linear-gradient(to right, var(--accent-purple), #4F46E5);
            color: white;
            border: none;
            padding: 12px 30px;
            font-size: 16px;
            font-weight: 600;
            border-radius: 30px;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 4px 12px rgba(99, 102, 241, 0.2);
            text-transform: uppercase;
            letter-spacing: 1px;
            text-decoration: none;
            display: inline-block;
        }

        .btn-submit:hover {
            transform: translateY(-2px);
            box-shadow: 0 6px 16px rgba(99, 102, 241, 0.3);
            filter: brightness(1.05);
        }

        .btn-dashboard {
            background: #FFFFFF;
            border: 1px solid var(--border-color);
            color: var(--text-main);
            margin-top: 15px;
            box-shadow: none;
        }

        .btn-dashboard:hover {
            background: #F8FAFC;
            border-color: var(--accent-cyan);
            color: var(--accent-cyan);
        }

        .buttons-group {
            display: flex;
            flex-direction: column;
            gap: 10px;
            align-items: center;
        }
    </style>
</head>
<body>

<div class="setup-container">
    <h1>Database Setup Manager</h1>
    <p>This script initializes the tables and schema for the cyber security laboratory modules. Existing databases or user records will be reset to default states.</p>

    <?php if ($message): ?>
        <div class="status-box success"><?php echo $message; ?></div>
    <?php endif; ?>

    <?php if ($error): ?>
        <div class="status-box error"><?php echo $error; ?></div>
    <?php endif; ?>

    <div class="db-status">
        Database Status: 
        <?php if ($db_selected): ?>
            <span style="color: var(--success);">Connected & Installed</span>
        <?php else: ?>
            <span style="color: var(--error);">Not Configured / Missing Tables</span>
        <?php endif; ?>
    </div>

    <div class="buttons-group">
        <form method="POST" action="">
            <button type="submit" name="setup_db" class="btn-submit">
                <?php echo $db_selected ? 'Reset Database' : 'Setup / Install Database'; ?>
            </button>
        </form>

        <a href="index.php" class="btn-submit btn-dashboard">Go to Portal Dashboard</a>
    </div>
</div>

</body>
</html>
