<?php
// Fonctions utilitaires

/**
 * Sécurise l'affichage d'une chaîne de caractères (protection XSS)
 */
function escape($string) {
    return htmlspecialchars($string, ENT_QUOTES, 'UTF-8');
}

/**
 * Affiche une chaîne sécurisée (échappée)
 */
function e($string) {
    echo escape($string);
}

/**
 * Retourne une chaîne sécurisée sans l'afficher
 */
function esc($string) {
    return escape($string);
}

/**
 * Génère une URL absolue
 */
function url($path = '') {
    $base_url = rtrim(BASE_URL, '/');
    $path = ltrim($path, '/');
    return $base_url . '/' . $path;
}

/**
 * Redirection HTTP
 */
function redirect($path = '') {
    $url = url($path);
    header("Location: $url");
    exit;
}

/**
 * Génère un token CSRF
 */
function csrf_token() {
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Vérifie un token CSRF
 */
function verify_csrf_token($token) {
    return isset($_SESSION['csrf_token']) && 
           $token !== null && 
           is_string($token) && 
           hash_equals($_SESSION['csrf_token'], $token);
}

/**
 * Définit un message flash
 */
function set_flash($type, $message) {
    $_SESSION['flash_messages'][$type][] = $message;
}

/**
 * Récupère et supprime les messages flash
 */
function get_flash_messages($type = null) {
    if (!isset($_SESSION['flash_messages'])) {
        return [];
    }

    if ($type) {
        $messages = $_SESSION['flash_messages'][$type] ?? [];
        unset($_SESSION['flash_messages'][$type]);
        return $messages;
    }

    $messages = $_SESSION['flash_messages'];
    unset($_SESSION['flash_messages']);
    return $messages;
}

/**
 * Vérifie s'il y a des messages flash
 */
function has_flash_messages($type = null) {
    if (!isset($_SESSION['flash_messages'])) {
        return false;
    }

    if ($type) {
        return !empty($_SESSION['flash_messages'][$type]);
    }

    return !empty($_SESSION['flash_messages']);
}

/**
 * Nettoie une chaîne de caractères
 */
function clean_input($data) {
    return $data;
}

/**
 * Valide une adresse email
 */
function validate_email($email) {
    return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
}

/**
 * Génère un mot de passe sécurisé
 */
function generate_password($length = 12) {
    $characters = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()';
    $password = '';
    for ($i = 0; $i < $length; $i++) {
        $password .= $characters[rand(0, strlen($characters) - 1)];
    }
    return $password;
}

/**
 * Hache un mot de passe
 */
function hash_password($password) {
    return password_hash($password, PASSWORD_DEFAULT);
}

/**
 * Vérifie un mot de passe
 */
function verify_password($password, $hash) {
    // Vérifier que le hash n'est pas null ou vide
    if (empty($hash)) {
        return false;
    }
    return password_verify($password, $hash);
}

/**
 * Formate une date
 */
function format_date($date, $format = 'd/m/Y H:i') {
    return date($format, strtotime($date));
}

/**
 * Vérifie si une requête est en POST
 */
function is_post() {
    return $_SERVER['REQUEST_METHOD'] === 'POST';
}

/**
 * Vérifie si une requête est en GET
 */
function is_get() {
    return $_SERVER['REQUEST_METHOD'] === 'GET';
}

/**
 * Retourne la valeur d'un paramètre POST
 */
function post($key, $default = null) {
    return $_POST[$key] ?? $default;
}

/**
 * Retourne la valeur d'un paramètre GET
 */
function get($key, $default = null) {
    return $_GET[$key] ?? $default;
}

/**
 * Vérifie si un utilisateur est connecté
 */
function is_logged_in() {
    return isset($_SESSION['user_id']);
}

/**
 * Protège une page en exigeant une connexion
 * Redirige vers la page de connexion si l'utilisateur n'est pas connecté
 */
function require_auth($redirect_to = null) {
    if (!is_logged_in()) {
        $current_page = $_GET['url'] ?? 'home';
        $redirect_url = $redirect_to ?? $current_page;
        redirect('auth/login?redirect=' . urlencode($redirect_url));
    }
}

/**
 * Retourne l'ID de l'utilisateur connecté
 */
function current_user_id() {
    return $_SESSION['user_id'] ?? null;
}

/**
 * Déconnecte l'utilisateur
 */
function logout() {
    session_destroy();
    redirect('auth/login');
}

/**
 * Formate un nombre
 */
function format_number($number, $decimals = 2) {
    return number_format($number, $decimals, ',', ' ');
}

/**
 * Génère un slug à partir d'une chaîne
 */
function generate_slug($string) {
    $string = strtolower($string);
    $string = preg_replace('/[^a-z0-9\s-]/', '', $string);
    $string = preg_replace('/[\s-]+/', '-', $string);
    return trim($string, '-');
}

/**
 * Valide un nom (nom ou prénom)
 */
function validate_name($name) {
    $name = trim($name);
    if (strlen($name) < 2 || strlen($name) > 50) {
        return false;
    }
    // Lettres, espaces, tirets et apostrophes uniquement
    return preg_match('/^[a-zA-ZÀ-ÿ\s\'-]+$/', $name);
}

/**
 * Valide un mot de passe selon les règles de sécurité
 */
function validate_password($password) {
    if (strlen($password) < 8) {
        return false;
    }
    
    // Au moins une minuscule, une majuscule et un chiffre
    if (!preg_match('/[a-z]/', $password)) return false;
    if (!preg_match('/[A-Z]/', $password)) return false;
    if (!preg_match('/[0-9]/', $password)) return false;
    
    return true;
}

/**
 * Valide une année
 */
function validate_year($year, $min_year = 1900) {
    $current_year = date('Y');
    return is_numeric($year) && $year >= $min_year && $year <= $current_year;
}

/**
 * Vérifie si un utilisateur est admin
 */
function is_admin() {
    return isset($_SESSION['user_role']) && $_SESSION['user_role'] === 'admin';
}

/**
 * Protège une page en exigeant des droits admin
 */
function require_admin() {
    require_auth();
    if (!is_admin()) {
        set_flash('error', 'Accès non autorisé.');
        redirect('home');
    }
}

/**
 * Formate une taille de fichier
 */
function format_file_size($bytes) {
    $units = ['B', 'KB', 'MB', 'GB'];
    $pow = floor(log($bytes) / log(1024));
    return round($bytes / (1024 ** $pow), 2) . ' ' . $units[$pow];
}

/**
 * Valide un fichier uploadé
 */
function validate_upload_file($file, $allowed_types = ['jpg', 'jpeg', 'png', 'gif'], $max_size = 2097152) {
    $errors = [];
    
    // Vérifier les erreurs d'upload
    if ($file['error'] !== UPLOAD_ERR_OK) {
        switch ($file['error']) {
            case UPLOAD_ERR_INI_SIZE:
            case UPLOAD_ERR_FORM_SIZE:
                $errors[] = 'Le fichier est trop volumineux.';
                break;
            case UPLOAD_ERR_PARTIAL:
                $errors[] = 'Le fichier n\'a été que partiellement uploadé.';
                break;
            case UPLOAD_ERR_NO_FILE:
                $errors[] = 'Aucun fichier n\'a été uploadé.';
                break;
            default:
                $errors[] = 'Erreur lors de l\'upload du fichier.';
        }
        return $errors;
    }
    
    // Vérifier la taille
    if ($file['size'] > $max_size) {
        $errors[] = 'Le fichier est trop volumineux (max: ' . format_file_size($max_size) . ').';
    }
    
    // Vérifier le type de fichier
    $extension = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!in_array($extension, $allowed_types)) {
        $errors[] = 'Type de fichier non autorisé. Types acceptés: ' . implode(', ', $allowed_types) . '.';
    }
    
    // Vérifier le type MIME
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $mime_type = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);
    
    $allowed_mimes = [
        'jpg' => 'image/jpeg',
        'jpeg' => 'image/jpeg',
        'png' => 'image/png',
        'gif' => 'image/gif'
    ];
    
    if (!in_array($mime_type, $allowed_mimes)) {
        $errors[] = 'Type de fichier non valide.';
    }
    
    return $errors;
}

/**
 * Génère un nom de fichier unique
 */
function generate_unique_filename($original_name) {
    $extension = pathinfo($original_name, PATHINFO_EXTENSION);
    return uniqid() . '_' . time() . '.' . $extension;
}

/**
 * Redimensionne une image
 */
function resize_image($source_path, $destination_path, $max_width = 300, $max_height = 400) {
    // Obtenir les dimensions de l'image source
    list($width, $height, $type) = getimagesize($source_path);
    
    // Calculer les nouvelles dimensions
    $ratio = min($max_width / $width, $max_height / $height);
    $new_width = (int)($width * $ratio);
    $new_height = (int)($height * $ratio);
    
    // Créer l'image source
    switch ($type) {
        case IMAGETYPE_JPEG:
            $source = imagecreatefromjpeg($source_path);
            break;
        case IMAGETYPE_PNG:
            $source = imagecreatefrompng($source_path);
            break;
        case IMAGETYPE_GIF:
            $source = imagecreatefromgif($source_path);
            break;
        default:
            return false;
    }
    
    // Créer la nouvelle image
    $destination = imagecreatetruecolor($new_width, $new_height);
    
    // Préserver la transparence pour PNG et GIF
    if ($type == IMAGETYPE_PNG || $type == IMAGETYPE_GIF) {
        imagealphablending($destination, false);
        imagesavealpha($destination, true);
        $transparent = imagecolorallocatealpha($destination, 255, 255, 255, 127);
        imagefilledrectangle($destination, 0, 0, $new_width, $new_height, $transparent);
    }
    
    // Redimensionner
    imagecopyresampled($destination, $source, 0, 0, 0, 0, $new_width, $new_height, $width, $height);
    
    // Sauvegarder
    switch ($type) {
        case IMAGETYPE_JPEG:
            $result = imagejpeg($destination, $destination_path, 90);
            break;
        case IMAGETYPE_PNG:
            $result = imagepng($destination, $destination_path);
            break;
        case IMAGETYPE_GIF:
            $result = imagegif($destination, $destination_path);
            break;
        default:
            $result = false;
    }
    
    // Libérer la mémoire
    imagedestroy($source);
    imagedestroy($destination);
    
    return $result;
}

/**
 * Génère une pagination
 */
function generate_pagination($current_page, $total_pages, $base_url, $params = []) {
    if ($total_pages <= 1) {
        return '';
    }
    
    $pagination = '<nav class="pagination">';
    $pagination .= '<ul class="pagination-list">';
    
    // Page précédente
    if ($current_page > 1) {
        $prev_params = array_merge($params, ['page' => $current_page - 1]);
        $prev_url = $base_url . '?' . http_build_query($prev_params);
        $pagination .= '<li><a href="' . esc($prev_url) . '">&laquo; Précédent</a></li>';
    }
    
    // Numéros de page
    $start = max(1, $current_page - 2);
    $end = min($total_pages, $current_page + 2);
    
    if ($start > 1) {
        $first_params = array_merge($params, ['page' => 1]);
        $first_url = $base_url . '?' . http_build_query($first_params);
        $pagination .= '<li><a href="' . esc($first_url) . '">1</a></li>';
        if ($start > 2) {
            $pagination .= '<li><span>...</span></li>';
        }
    }
    
    for ($i = $start; $i <= $end; $i++) {
        if ($i == $current_page) {
            $pagination .= '<li class="active"><span>' . $i . '</span></li>';
        } else {
            $page_params = array_merge($params, ['page' => $i]);
            $page_url = $base_url . '?' . http_build_query($page_params);
            $pagination .= '<li><a href="' . esc($page_url) . '">' . $i . '</a></li>';
        }
    }
    
    if ($end < $total_pages) {
        if ($end < $total_pages - 1) {
            $pagination .= '<li><span>...</span></li>';
        }
        $last_params = array_merge($params, ['page' => $total_pages]);
        $last_url = $base_url . '?' . http_build_query($last_params);
        $pagination .= '<li><a href="' . esc($last_url) . '">' . $total_pages . '</a></li>';
    }
    
    // Page suivante
    if ($current_page < $total_pages) {
        $next_params = array_merge($params, ['page' => $current_page + 1]);
        $next_url = $base_url . '?' . http_build_query($next_params);
        $pagination .= '<li><a href="' . esc($next_url) . '">Suivant &raquo;</a></li>';
    }
    
    $pagination .= '</ul>';
    $pagination .= '</nav>';
    
    return $pagination;
} 