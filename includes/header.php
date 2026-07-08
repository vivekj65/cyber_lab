<?php
require_once(dirname(__FILE__) . '/../db_connect.php');

// Define root URL paths to ensure references work from nested subdirectories
$root_url = '/Cyber';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cyber Security Lab Portal</title>
    <!-- Include premium Google Fonts -->
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800&family=Fira+Code:wght@400;500;600&display=swap" rel="stylesheet">
    <!-- Main Style Sheet -->
    <link rel="stylesheet" href="<?php echo $root_url; ?>/assets/css/style.css">
</head>
<body>
    <div class="app-wrapper">
