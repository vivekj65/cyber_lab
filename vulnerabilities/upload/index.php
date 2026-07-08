<?php
require_once('../../db_connect.php');

$html = '';
$upload_dir = dirname(__FILE__) . '/uploads/';

// Ensure uploads folder exists
if (!file_exists($upload_dir)) {
    mkdir($upload_dir, 0777, true);
}

if (isset($_POST['Upload'])) {
    $level = getSecurityLevel();
    
    $uploaded_name = $_FILES['uploaded']['name'];
    $uploaded_ext  = substr($uploaded_name, strrpos($uploaded_name, '.') + 1);
    $uploaded_size = $_FILES['uploaded']['size'];
    $uploaded_tmp  = $_FILES['uploaded']['tmp_name'];
    $uploaded_type = $_FILES['uploaded']['type'];
    
    $target_path   = $upload_dir . $uploaded_name;
    
    if ($level == 'low') {
        // Direct upload without checking
        if (move_uploaded_file($uploaded_tmp, $target_path)) {
            $html = "<p class='alert-success' style='padding:10px; border-radius:5px;'>Upload successful: <a href='uploads/" . htmlspecialchars($uploaded_name) . "' target='_blank'>uploads/" . htmlspecialchars($uploaded_name) . "</a></p>";
        } else {
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Upload failed.</p>";
        }
    } 
    elseif ($level == 'medium') {
        // Validates content type (MIME type header check only, bypassable via interception)
        if (($uploaded_type == "image/jpeg" || $uploaded_type == "image/png") && ($uploaded_size < 100000)) {
            if (move_uploaded_file($uploaded_tmp, $target_path)) {
                $html = "<p class='alert-success' style='padding:10px; border-radius:5px;'>Upload successful: <a href='uploads/" . htmlspecialchars($uploaded_name) . "' target='_blank'>uploads/" . htmlspecialchars($uploaded_name) . "</a></p>";
            } else {
                $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Upload failed.</p>";
            }
        } else {
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Invalid file type. Only JPEG and PNG images under 100KB are accepted.</p>";
        }
    } 
    elseif ($level == 'high') {
        // Extension blacklist - blocks generic php extensions but misses alternatives (.phar, .php7, etc.)
        if (!preg_match('/\.?(php|php3|php4|php5|phtml)$/i', $uploaded_name) && ($uploaded_size < 100000)) {
            if (move_uploaded_file($uploaded_tmp, $target_path)) {
                $html = "<p class='alert-success' style='padding:10px; border-radius:5px;'>Upload successful: <a href='uploads/" . htmlspecialchars($uploaded_name) . "' target='_blank'>uploads/" . htmlspecialchars($uploaded_name) . "</a></p>";
            } else {
                $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Upload failed.</p>";
            }
        } else {
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>File type rejected. Extensions matching php, php3, php4, php5, phtml are blocked.</p>";
        }
    } 
    elseif ($level == 'impossible') {
        // Secure upload: verifies real image contents, updates filename randomly, and appends a fixed extension
        if (($uploaded_ext == "jpg" || $uploaded_ext == "jpeg" || $uploaded_ext == "png") && ($uploaded_size < 100000)) {
            // Check real image details
            if (@getimagesize($uploaded_tmp)) {
                // Rename randomly
                $temp_name = md5(uniqid(microtime(), true)) . '.' . $uploaded_ext;
                $target_path = $upload_dir . $temp_name;
                
                if (move_uploaded_file($uploaded_tmp, $target_path)) {
                    $html = "<p class='alert-success' style='padding:10px; border-radius:5px;'>Upload successful: <a href='uploads/" . htmlspecialchars($temp_name) . "' target='_blank'>uploads/" . htmlspecialchars($temp_name) . "</a></p>";
                } else {
                    $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Upload failed.</p>";
                }
            } else {
                $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>File contents validation failed. Not a valid image file.</p>";
            }
        } else {
            $html = "<p class='alert-error' style='padding:10px; border-radius:5px;'>Invalid extension. Only .jpg, .jpeg, and .png allowed.</p>";
        }
    }
}

include('../../includes/header.php');
include('../../includes/sidebar.php');
?>

<div class="cyber-card">
    <h2>Insecure File Upload Challenge</h2>
    <p>Upload an image to profile. Explore how extensions are parsed and validate uploaded targets.</p>

    <!-- File upload forms require enctype -->
    <form method="POST" action="" enctype="multipart/form-data" style="margin: 25px 0;">
        <input type="hidden" name="MAX_FILE_SIZE" value="100000">
        <div class="form-group">
            <label for="uploaded">Choose Image File (max 100KB):</label>
            <input type="file" id="uploaded" name="uploaded" class="form-control" style="padding: 8px;" required>
        </div>
        <button type="submit" name="Upload" class="btn-cyber">Upload Image</button>
    </form>

    <?php if ($html !== ''): ?>
        <div class="cyber-alert alert-success" style="flex-direction: column; align-items: flex-start;">
            <strong style="margin-bottom: 5px;">Response:</strong>
            <div><?php echo $html; ?></div>
        </div>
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
            <h3>File Upload Hints</h3>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Low Level:</strong> Accepts any files without verification. Upload a PHP shell script (e.g. `shell.php`) and access the direct link returned.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Medium Level:</strong> Verifies the client-sent MIME type header is `image/jpeg` or `image/png`. Intercept the request and rename the MIME header back to valid content values while uploading a PHP script.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>High Level:</strong> Blocks file extensions using regex patterns checking for `php`, `php3`, `php4`, `php5`, `phtml`. Upload utilizing alternative extensions like `.phar` or `.php7` to bypass filter criteria.
            </p>
            <p style="margin-top: 10px; line-height: 1.6;">
                <strong>Impossible Level:</strong> Performs deep image content checks, changes files to randomized hashes, and reformats extension lists safely, denying executable options.
            </p>
        </div>

        <div id="tab-code-low" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// File Upload - Low Level</span>
$target_path = $upload_dir . $_FILES['uploaded']['name'];
move_uploaded_file($_FILES['uploaded']['tmp_name'], $target_path);
                </pre>
            </div>
        </div>

        <div id="tab-code-med" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// File Upload - Medium Level</span>
// Validates client MIME type header
if ($_FILES['uploaded']['type'] == "image/jpeg") {
    move_uploaded_file($_FILES['uploaded']['tmp_name'], $target_path);
}
                </pre>
            </div>
        </div>

        <div id="tab-code-high" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// File Upload - High Level</span>
// Blocks standard php extensions using regular expressions
if (!preg_match('/\.?(php|php3|php4|php5|phtml)$/i', $_FILES['uploaded']['name'])) {
    move_uploaded_file($_FILES['uploaded']['tmp_name'], $target_path);
}
                </pre>
            </div>
        </div>

        <div id="tab-code-imp" class="tab-pane">
            <div class="code-panel">
                <pre>
<span class="hl-comment">// File Upload - Impossible Level</span>
// Validates real image data, hashes name, sets hard extension
if (getimagesize($_FILES['uploaded']['tmp_name'])) {
    $temp_name = md5(uniqid()) . '.' . $uploaded_ext;
    move_uploaded_file($_FILES['uploaded']['tmp_name'], $upload_dir . $temp_name);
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
<span class="hl-comment">// Upload - Low Level</span>
$target_path = $upload_dir . $_FILES['uploaded']['name'];
move_uploaded_file($_FILES['uploaded']['tmp_name'], $target_path);
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Medium Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// Upload - Medium Level</span>
if ($_FILES['uploaded']['type'] == "image/jpeg") {
    move_uploaded_file($_FILES['uploaded']['tmp_name'], ...);
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>High Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// Upload - High Level</span>
if (!preg_match('/\.?(php|php3|php4|php5|phtml)$/i', ...)) {
    move_uploaded_file($_FILES['uploaded']['tmp_name'], ...);
}
                        </pre>
                    </div>
                </div>
                <div class="compare-box">
                    <h4>Impossible Level</h4>
                    <div class="code-panel">
                        <pre>
<span class="hl-comment">// Upload - Impossible Level</span>
if (getimagesize($_FILES['uploaded']['tmp_name'])) {
    $temp_name = md5(uniqid()) . '.' . $uploaded_ext;
    move_uploaded_file(..., $upload_dir . $temp_name);
}
                        </pre>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include('../../includes/footer.php'); ?>
