<?php
header('Content-Type: application/json; charset=UTF-8');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Method not allowed']);
    exit;
}

// Honeypot check (bots fill hidden fields)
$honeypot = isset($_POST['website']) ? trim($_POST['website']) : '';
if ($honeypot !== '') {
    echo json_encode(['status' => 'success', 'message' => 'Thank you.']);
    exit;
}

// Per-IP rate limiting (max 3 submissions per 10 minutes)
$raw_ip = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
$client_ip = filter_var($raw_ip, FILTER_VALIDATE_IP) ?: ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
$rl_file = sys_get_temp_dir() . '/kebazz_rl_' . hash('sha256', $client_ip) . '.json';
$now = time();
$window = 600; // 10 minutes
$max_requests = 3;

$fp = @fopen($rl_file, 'c+');
if ($fp) {
    flock($fp, LOCK_EX);
    $raw = stream_get_contents($fp);
    $timestamps = json_decode($raw ?: '[]', true);
    if (!is_array($timestamps)) {
        $timestamps = [];
    }
    $timestamps = array_values(array_filter($timestamps, fn($ts) => is_int($ts) && ($now - $ts) < $window));

    if (count($timestamps) >= $max_requests) {
        flock($fp, LOCK_UN);
        fclose($fp);
        http_response_code(429);
        echo json_encode(['status' => 'error', 'message' => 'Too many inquiries sent recently. Please wait a few minutes or call 076 842 8631.']);
        exit;
    }

    $timestamps[] = $now;
    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, json_encode($timestamps));
    fflush($fp);
    flock($fp, LOCK_UN);
    fclose($fp);
}

// 1. Load Mail Configuration
$secure_config = '/home/kebazz/mail-config.php';
$local_config = __DIR__ . '/mail-config.php';

if (file_exists($secure_config)) {
    require_once $secure_config;
} elseif (file_exists($local_config)) {
    require_once $local_config;
} else {
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Mail configuration file not found.']);
    exit;
}

// 2. Extract and Validate POST inputs
$name = isset($_POST['name']) ? strip_tags(trim($_POST['name'])) : '';
$email = isset($_POST['email']) ? filter_var(trim($_POST['email']), FILTER_VALIDATE_EMAIL) : '';
$service = isset($_POST['service']) ? strip_tags(trim($_POST['service'])) : '';
$message = isset($_POST['message']) ? strip_tags(trim($_POST['message'])) : '';

$allowed_services = [
    'Mobile Apps Development',
    'Custom Web Development',
    'POS System — Retail Operations',
    'POS System — Restaurant Operations',
    'HRM & Fingerprint Solutions',
    'GemERP.lk Demo',
    'Hisab.lk Demo',
];

$str_len = static fn(string $s): int => function_exists('mb_strlen') ? mb_strlen($s, 'UTF-8') : strlen($s);

if (
    $name === '' || $str_len($name) < 2 || $str_len($name) > 100 ||
    !$email || strlen($email) > 150 ||
    !in_array($service, $allowed_services, true) ||
    $str_len($message) < 10 || $str_len($message) > 3000
) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Please complete all fields within valid limits.']);
    exit;
}

// Strip header injection characters
$safe_name = str_replace(["\r", "\n"], '', $name);
$safe_email = str_replace(["\r", "\n"], '', $email);

function smtp_read_response($socket, $expected_code) {
    $response = '';
    while ($line = fgets($socket, 512)) {
        $response .= $line;
        if (substr($line, 3, 1) === ' ') {
            break;
        }
    }
    $code = substr($response, 0, 3);
    if ($code !== (string)$expected_code) {
        throw new Exception("SMTP Error: Expected $expected_code, got: " . trim($response));
    }
    return $response;
}

function send_smtp_email($to, $subject, $body, $reply_to_email, $reply_to_name) {
    $host = SMTP_HOST;
    $port = (int)SMTP_PORT;
    $username = SMTP_USER;
    $password = SMTP_PASS;
    $timeout = 15;

    $context = stream_context_create([
        'ssl' => [
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
        ],
    ]);

    $remote = ($port === 465 ? 'ssl://' : 'tcp://') . $host . ':' . $port;
    $socket = @stream_socket_client($remote, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
    if (!$socket) {
        throw new Exception("Connection failed: $errstr ($errno)");
    }

    try {
        smtp_read_response($socket, 220);

        fwrite($socket, "EHLO kebazz.com\r\n");
        smtp_read_response($socket, 250);

        if ($port !== 465) {
            fwrite($socket, "STARTTLS\r\n");
            smtp_read_response($socket, 220);

            $crypto_method = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
            if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
                $crypto_method |= STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
            }
            $crypto = stream_socket_enable_crypto($socket, true, $crypto_method);
            if (!$crypto) {
                throw new Exception('Failed to enable TLS encryption');
            }

            fwrite($socket, "EHLO kebazz.com\r\n");
            smtp_read_response($socket, 250);
        }

        fwrite($socket, "AUTH LOGIN\r\n");
        smtp_read_response($socket, 334);

        fwrite($socket, base64_encode($username) . "\r\n");
        smtp_read_response($socket, 334);

        fwrite($socket, base64_encode($password) . "\r\n");
        smtp_read_response($socket, 235);

        fwrite($socket, "MAIL FROM: <$username>\r\n");
        smtp_read_response($socket, 250);

        fwrite($socket, "RCPT TO: <$to>\r\n");
        smtp_read_response($socket, 250);

        fwrite($socket, "DATA\r\n");
        smtp_read_response($socket, 354);

        $headers = "From: Kebazz Technologies <$username>\r\n";
        $headers .= "To: $to\r\n";
        $headers .= "Reply-To: $reply_to_name <$reply_to_email>\r\n";
        $headers .= "Subject: $subject\r\n";
        $headers .= "MIME-Version: 1.0\r\n";
        $headers .= "Content-Type: text/plain; charset=UTF-8\r\n";
        $headers .= "X-Mailer: PHP-SMTP-Client\r\n\r\n";

        fwrite($socket, $headers . $body . "\r\n.\r\n");
        smtp_read_response($socket, 250);

        fwrite($socket, "QUIT\r\n");
        fclose($socket);
        return true;
    } catch (Exception $e) {
        @fclose($socket);
        throw $e;
    }
}

$email_content = "====================================================\n";
$email_content .= "  NEW INQUIRY FROM KEBAZZ.COM\n";
$email_content .= "====================================================\n\n";
$email_content .= "Name:    $safe_name\n";
$email_content .= "Email:   $safe_email\n";
$email_content .= "Topic:   $service\n\n";
$email_content .= "Brief:\n";
$email_content .= "----------------------------------------------------\n";
$email_content .= "$message\n\n";
$email_content .= "----------------------------------------------------\n";
$email_content .= "Submitted: " . date('Y-m-d H:i:s') . "\n";
$email_content .= "IP:        " . ($_SERVER['REMOTE_ADDR'] ?? 'unknown') . "\n";

$to = 'info@kebazz.com';
$subject = "New Kebazz Inquiry: $safe_name ($service)";

try {
    send_smtp_email($to, $subject, $email_content, $safe_email, $safe_name);
    echo json_encode(['status' => 'success', 'message' => 'Inquiry sent successfully.']);
} catch (Exception $e) {
    error_log('Kebazz SMTP failed: ' . $e->getMessage());

    // Fallback to cPanel local mail() / Exim if SMTP socket is blocked or cert mismatches
    $from_addr = defined('SMTP_USER') ? SMTP_USER : 'info@kebazz.com';
    $fallback_headers = "From: Kebazz Technologies <$from_addr>\r\n"
        . "Reply-To: $safe_name <$safe_email>\r\n"
        . "MIME-Version: 1.0\r\n"
        . "Content-Type: text/plain; charset=UTF-8\r\n";

    if (@mail($to, $subject, $email_content, $fallback_headers)) {
        echo json_encode(['status' => 'success', 'message' => 'Inquiry sent successfully.']);
        exit;
    }

    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Unable to deliver your inquiry via mail server.']);
}
