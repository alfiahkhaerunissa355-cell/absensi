<?php

declare(strict_types=1);

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/helpers.php';

setJsonHeaders();

// Handle preflight OPTIONS
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

$method   = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$pathInfo = trim((string)($_SERVER['PATH_INFO'] ?? ''), '/');

// ── Fungsi membaca data PUT ───────────────────────────────────────────────────
function readPutRequestData(): array
{
    $contentType = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
    $raw         = file_get_contents('php://input');

    if ($raw === false) {
        return ['fields' => [], 'files' => []];
    }

    if (str_contains($contentType, 'application/json')) {
        $decoded = json_decode($raw, true);
        return ['fields' => is_array($decoded) ? $decoded : [], 'files' => []];
    }

    if (str_contains($contentType, 'application/x-www-form-urlencoded')) {
        parse_str($raw, $parsed);
        return ['fields' => is_array($parsed) ? $parsed : [], 'files' => []];
    }

    if (str_contains($contentType, 'multipart/form-data') &&
        preg_match('/boundary=(.*)$/', $contentType, $matches) === 1) {

        $boundary = trim($matches[1], "\"' ");
        if ($boundary === '') {
            return ['fields' => [], 'files' => []];
        }

        $parts  = explode('--' . $boundary, $raw);
        $fields = [];
        $files  = [];

        foreach ($parts as $part) {
            $part = ltrim($part, "\r\n");
            $part = rtrim($part, "\r\n");
            if ($part === '' || $part === '--') {
                continue;
            }

            $sections = explode("\r\n\r\n", $part, 2);
            if (count($sections) !== 2) {
                continue;
            }

            [$rawHeaders, $value] = $sections;

            if (preg_match('/name="([^"]+)"/i', $rawHeaders, $nameMatches) !== 1) {
                continue;
            }

            if (str_ends_with($value, "\r\n")) {
                $value = substr($value, 0, -2);
            }

            $fieldName = $nameMatches[1];

            if (preg_match('/filename="([^"]*?)"/i', $rawHeaders, $fileMatches) === 1) {
                $contentTypeMatch = [];
                preg_match('/content-type:\s*([^\r\n]+)/i', $rawHeaders, $contentTypeMatch);
                $files[$fieldName] = [
                    'filename'     => $fileMatches[1],
                    'content_type' => $contentTypeMatch[1] ?? '',
                    'content'      => $value,
                ];
                continue;
            }

            $fields[$fieldName] = $value;
        }

        return ['fields' => $fields, 'files' => $files];
    }

    return ['fields' => [], 'files' => []];
}

// ── Routing ───────────────────────────────────────────────────────────────────
if ($pathInfo !== '') {
    $endpoint = strtolower(explode('/', $pathInfo)[0]);
} else {
    $uriPath        = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?? '/';
    $basePath       = trim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
    $normalizedPath = trim($uriPath, '/');

    if ($basePath !== '' && str_starts_with($normalizedPath, $basePath . '/')) {
        $normalizedPath = substr($normalizedPath, strlen($basePath) + 1);
    } elseif ($normalizedPath === $basePath) {
        $normalizedPath = '';
    }

    $segments = $normalizedPath === '' ? [] : explode('/', $normalizedPath);
    $segments = array_values(array_filter(array_map(
        static fn(string $segment): string => strtolower(trim($segment)),
        $segments
    )));

    if (($segments[0] ?? '') === 'index.php') {
        array_shift($segments);
    }

    $endpoint = $segments[0] ?? '';
}

// ── Endpoint Handlers ─────────────────────────────────────────────────────────
try {

    // GET /ping
    if ($method === 'GET' && ($endpoint === '' || $endpoint === 'ping')) {
        jsonResponse(200, [
            'success' => true,
            'message' => 'API absen aktif',
        ]);
    }

    // POST /login
    if ($method === 'POST' && $endpoint === 'login') {
        $data     = readJsonBody();
        $nik      = trim((string)($data['nik'] ?? ''));
        $password = (string)($data['password'] ?? '');

        if ($nik === '' || $password === '') {
            jsonResponse(422, ['success' => false, 'message' => 'nik dan password wajib diisi']);
        }

        $stmt = db()->prepare(
            'SELECT NIK, NAMA, EMAIL, FOTO, PASSWORD FROM user WHERE NIK = :nik LIMIT 1'
        );
        $stmt->execute(['nik' => $nik]);
        $user = $stmt->fetch();

        if (!$user) {
            jsonResponse(401, ['success' => false, 'message' => 'Akun tidak ditemukan']);
        }

        $storedPassword  = (string)$user['PASSWORD'];
        $isValidPassword = password_verify($password, $storedPassword)
                        || hash_equals($storedPassword, $password);

        if (!$isValidPassword) {
            jsonResponse(401, ['success' => false, 'message' => 'Password salah']);
        }

        unset($user['PASSWORD']);
        jsonResponse(200, [
            'success' => true,
            'message' => 'Login berhasil',
            'data'    => $user,
        ]);
    }

    // POST /register
    if ($method === 'POST' && $endpoint === 'register') {
        $data = readJsonBody();
        if ($data === []) {
            $data = $_POST;
        }

        $nik      = trim((string)($data['nik'] ?? ''));
        $nama     = trim((string)($data['nama'] ?? ''));
        $email    = trim((string)($data['email'] ?? ''));
        $password = trim((string)($data['password'] ?? ''));
        $foto     = trim((string)($data['foto_base64'] ?? ''));

        if ($nik === '' || $nama === '' || $email === '' || $password === '') {
            jsonResponse(422, ['success' => false, 'message' => 'nik, nama, email, password wajib diisi']);
        }

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            jsonResponse(422, ['success' => false, 'message' => 'Format email tidak valid']);
        }

        $checkNik = db()->prepare('SELECT NIK FROM user WHERE NIK = :nik LIMIT 1');
        $checkNik->execute(['nik' => $nik]);
        if ($checkNik->fetch()) {
            jsonResponse(409, ['success' => false, 'message' => 'NIK sudah terdaftar']);
        }

        $hashedPassword = password_hash($password, PASSWORD_BCRYPT);
        $insert = db()->prepare(
            'INSERT INTO user (NIK, NAMA, EMAIL, FOTO, PASSWORD) VALUES (:nik, :nama, :email, :foto, :password)'
        );
        $insert->execute([
            'nik'      => $nik,
            'nama'     => $nama,
            'email'    => $email,
            'foto'     => $foto,
            'password' => $hashedPassword,
        ]);

        jsonResponse(201, ['success' => true, 'message' => 'Register berhasil']);
    }

    // POST /absensi
    if ($method === 'POST' && $endpoint === 'absensi') {
        $data = readJsonBody();
        if ($data === []) {
            $data = $_POST;
        }

        $nik           = trim((string)($data['nik'] ?? ''));
        $type          = strtolower(trim((string)($data['type'] ?? '')));
        $timeInOut     = trim((string)($data['timeinout'] ?? ''));
        $fotoSelfie    = trim((string)($data['fotoselfie'] ?? ''));
        $uploadedPhoto = $_FILES['foto'] ?? null;

        if ($nik === '' || $type === '' || $timeInOut === '' ||
            ($fotoSelfie === '' && !is_array($uploadedPhoto))) {
            jsonResponse(422, [
                'success' => false,
                'message' => 'nik, type, timeinout, dan foto (fotoselfie atau file foto) wajib diisi',
            ]);
        }

        $dateTime = DateTime::createFromFormat('Y-m-d H:i:s', $timeInOut);
        if (!$dateTime || $dateTime->format('Y-m-d H:i:s') !== $timeInOut) {
            jsonResponse(422, ['success' => false, 'message' => 'Format timeinout harus Y-m-d H:i:s']);
        }

        if (!in_array($type, ['masuk', 'keluar'], true)) {
            jsonResponse(422, ['success' => false, 'message' => 'type hanya boleh masuk atau keluar']);
        }

        $finalFotoSelfie = $fotoSelfie;
        $photoBinary     = null;
        $extension       = 'jpg';

        if (is_array($uploadedPhoto)) {
            $uploadError = (int)($uploadedPhoto['error'] ?? UPLOAD_ERR_NO_FILE);
            if ($uploadError !== UPLOAD_ERR_OK && $uploadError !== UPLOAD_ERR_NO_FILE) {
                jsonResponse(422, ['success' => false, 'message' => 'Upload foto gagal']);
            }
            if ($uploadError === UPLOAD_ERR_OK) {
                $uploadedFilename = trim((string)($uploadedPhoto['name'] ?? ''));
                $uploadedTmpPath  = (string)($uploadedPhoto['tmp_name'] ?? '');
                $uploadedMimeType = strtolower(trim((string)($uploadedPhoto['type'] ?? '')));
                $photoBinary      = $uploadedTmpPath !== '' ? file_get_contents($uploadedTmpPath) : false;

                if ($photoBinary === false) {
                    jsonResponse(422, ['success' => false, 'message' => 'File foto tidak dapat dibaca']);
                }

                $extension = strtolower(pathinfo($uploadedFilename, PATHINFO_EXTENSION));
                if ($extension === '') {
                    $mimeToExtension = [
                        'image/jpeg' => 'jpg', 'image/jpg' => 'jpg',
                        'image/png'  => 'png', 'image/webp' => 'webp',
                    ];
                    $extension = $mimeToExtension[$uploadedMimeType] ?? 'jpg';
                }
            }
        }

        if (!is_string($photoBinary) && $fotoSelfie !== '' &&
            !preg_match('/^https?:\/\//i', $fotoSelfie)) {

            if (preg_match('/^data:image\/([a-zA-Z0-9]+);base64,/', $fotoSelfie, $matches) === 1) {
                $extension  = strtolower($matches[1]);
                $fotoSelfie = substr($fotoSelfie, strpos($fotoSelfie, ',') + 1);
            }

            $decoded = base64_decode($fotoSelfie, true);
            if ($decoded === false) {
                jsonResponse(422, ['success' => false, 'message' => 'fotoselfie base64 tidak valid']);
            }
            $photoBinary = $decoded;
        }

        if (is_string($photoBinary)) {
            $allowedExtensions = ['jpg', 'jpeg', 'png', 'webp'];
            if (!in_array($extension, $allowedExtensions, true)) {
                jsonResponse(422, ['success' => false, 'message' => 'Format foto harus jpg, jpeg, png, atau webp']);
            }

            $photoDirectory = __DIR__ . '/imgabsensi';
            if (!is_dir($photoDirectory) && !mkdir($photoDirectory, 0777, true) && !is_dir($photoDirectory)) {
                jsonResponse(500, ['success' => false, 'message' => 'Gagal membuat folder imgabsensi']);
            }

            $photoFileName = sprintf('%s-%s-%s.%s', $nik, date('YmdHis'), bin2hex(random_bytes(4)), $extension);
            $photoPath     = $photoDirectory . '/' . $photoFileName;

            if (file_put_contents($photoPath, $photoBinary) === false) {
                jsonResponse(500, ['success' => false, 'message' => 'Gagal menyimpan file foto absensi']);
            }

            $scheme          = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
            $host            = $_SERVER['HTTP_HOST'] ?? '127.0.0.1';
            $baseUri         = trim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
            $finalFotoSelfie = $scheme . '://' . $host . ($baseUri !== '' ? '/' . $baseUri : '') . '/imgabsensi/' . $photoFileName;
        }

        $insert = db()->prepare(
            'INSERT INTO absen (NIK, timeinout, type, fotoselfie) VALUES (:nik, :timeinout, :type, :fotoselfie)'
        );
        $insert->execute([
            'nik'        => $nik,
            'timeinout'  => $timeInOut,
            'type'       => $type,
            'fotoselfie' => $finalFotoSelfie,
        ]);

        jsonResponse(201, ['success' => true, 'message' => 'Data absensi tersimpan']);
    }

    // GET /riwayat?nik=xxx
    if ($method === 'GET' && $endpoint === 'riwayat') {
        $nik = trim((string)($_GET['nik'] ?? ''));
        if ($nik === '') {
            jsonResponse(422, ['success' => false, 'message' => 'Query parameter nik wajib diisi']);
        }

        $stmt = db()->prepare(
            'SELECT NIK, timeinout, type, fotoselfie, timestamp FROM absen WHERE NIK = :nik ORDER BY timeinout DESC'
        );
        $stmt->execute(['nik' => $nik]);
        $rows = $stmt->fetchAll();

        jsonResponse(200, [
            'success' => true,
            'message' => 'Riwayat absensi ditemukan',
            'data'    => $rows,
        ]);
    }

    // GET /user?nik=xxx
    if ($method === 'GET' && $endpoint === 'user') {
        $nik = trim((string)($_GET['nik'] ?? ''));
        if ($nik === '') {
            jsonResponse(422, ['success' => false, 'message' => 'Query parameter nik wajib diisi']);
        }

        $stmt = db()->prepare(
            'SELECT NIK, NAMA, EMAIL, FOTO FROM user WHERE NIK = :nik LIMIT 1'
        );
        $stmt->execute(['nik' => $nik]);
        $user = $stmt->fetch();

        if (!$user) {
            jsonResponse(404, ['success' => false, 'message' => 'User tidak ditemukan']);
        }

        jsonResponse(200, [
            'success' => true,
            'message' => 'Data user ditemukan',
            'data'    => $user,
        ]);
    }

    // PUT /user
    if ($method === 'PUT' && $endpoint === 'user') {
        $requestData   = readPutRequestData();
        $data          = $requestData['fields'] ?? [];
        $files         = $requestData['files'] ?? [];

        $nik           = trim((string)($data['nik'] ?? ''));
        $nama          = trim((string)($data['nama'] ?? ''));
        $email         = trim((string)($data['email'] ?? ''));
        $fotoBase64    = trim((string)($data['foto_base64'] ?? ''));
        $uploadedPhoto = $files['foto'] ?? null;

        if ($nik === '' || $nama === '' || $email === '' ||
            ($fotoBase64 === '' && !is_array($uploadedPhoto))) {
            jsonResponse(422, [
                'success' => false,
                'message' => 'nik, nama, email, dan foto (foto_base64 atau file foto) wajib diisi',
            ]);
        }

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            jsonResponse(422, ['success' => false, 'message' => 'Format email tidak valid']);
        }

        $userCheck = db()->prepare('SELECT NIK FROM user WHERE NIK = :nik LIMIT 1');
        $userCheck->execute(['nik' => $nik]);
        if (!$userCheck->fetch()) {
            jsonResponse(404, ['success' => false, 'message' => 'User tidak ditemukan']);
        }

        $extension   = 'jpg';
        $photoBinary = null;

        if (is_array($uploadedPhoto)) {
            $uploadedFilename = trim((string)($uploadedPhoto['filename'] ?? ''));
            $uploadedMimeType = strtolower(trim((string)($uploadedPhoto['content_type'] ?? '')));
            $photoBinary      = (string)($uploadedPhoto['content'] ?? '');
            $extension        = strtolower(pathinfo($uploadedFilename, PATHINFO_EXTENSION));

            if ($extension === '') {
                $mimeToExtension = [
                    'image/jpeg' => 'jpg', 'image/jpg' => 'jpg',
                    'image/png'  => 'png', 'image/webp' => 'webp',
                ];
                $extension = $mimeToExtension[$uploadedMimeType] ?? 'jpg';
            }
        } else {
            if (preg_match('/^data:image\/([a-zA-Z0-9]+);base64,/', $fotoBase64, $matches) === 1) {
                $extension  = strtolower($matches[1]);
                $fotoBase64 = substr($fotoBase64, strpos($fotoBase64, ',') + 1);
            }
            $photoBinary = base64_decode($fotoBase64, true);
            if ($photoBinary === false) {
                jsonResponse(422, ['success' => false, 'message' => 'foto_base64 tidak valid']);
            }
        }

        $allowedExtensions = ['jpg', 'jpeg', 'png', 'webp'];
        if (!in_array($extension, $allowedExtensions, true)) {
            jsonResponse(422, ['success' => false, 'message' => 'Format foto harus jpg, jpeg, png, atau webp']);
        }

        $photoDirectory = __DIR__ . '/imguser';
        if (!is_dir($photoDirectory) && !mkdir($photoDirectory, 0777, true) && !is_dir($photoDirectory)) {
            jsonResponse(500, ['success' => false, 'message' => 'Gagal membuat folder imguser']);
        }

        $photoFileName = sprintf('%s-%s-%s.%s', $nik, date('YmdHis'), bin2hex(random_bytes(4)), $extension);
        $photoPath     = $photoDirectory . '/' . $photoFileName;

        if (file_put_contents($photoPath, $photoBinary) === false) {
            jsonResponse(500, ['success' => false, 'message' => 'Gagal menyimpan file foto']);
        }

        $scheme   = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
        $host     = $_SERVER['HTTP_HOST'] ?? '127.0.0.1';
        $baseUri  = trim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
        $photoUrl = $scheme . '://' . $host . ($baseUri !== '' ? '/' . $baseUri : '') . '/imguser/' . $photoFileName;

        $update = db()->prepare(
            'UPDATE user SET NAMA = :nama, EMAIL = :email, FOTO = :foto WHERE NIK = :nik'
        );
        $update->execute([
            'nama'  => $nama,
            'email' => $email,
            'foto'  => $photoUrl,
            'nik'   => $nik,
        ]);

        jsonResponse(200, [
            'success' => true,
            'message' => 'Data user berhasil diperbarui',
            'data'    => [
                'nik'   => $nik,
                'nama'  => $nama,
                'email' => $email,
                'foto'  => $photoUrl,
            ],
        ]);
    }

    // 404
    jsonResponse(404, ['success' => false, 'message' => 'Endpoint tidak ditemukan']);

} catch (Throwable $e) {
    jsonResponse(500, ['success' => false, 'message' => 'Server error: ' . $e->getMessage()]);
}