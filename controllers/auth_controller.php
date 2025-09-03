<?php
// Contrôleur d'authentification

/**
 * Page de connexion
 */
function auth_login() {

    // Rediriger si déjà connecté
    if (is_logged_in()) {
        redirect('home');
    }
    
    // recuperer l'url de redirection souhaitee
    $redirect_url = get('redirect', 'home/profile');
    
    $data = [
        'title' => 'Connexion',
        'redirect_url' => $redirect_url
    ];
    
    if (is_post()) {
        $email = clean_input(post('email'));
        $password = post('password');
        $redirect_after_login = post('redirect_url', 'home/profile');
        
        if (empty($email) || empty($password)) {
            set_flash('error', 'Email et mot de passe obligatoires.');
        } else {
            // Rechercher l'utilisateur
            $user = get_user_by_email($email);
            
            // Vérifier si l'utilisateur existe et si le mot de passe est correct
            if ($user && !empty($user['mot_de_passe']) && verify_password($password, $user['mot_de_passe'])) {
                // Connexion réussie
                $_SESSION['user_id'] = $user['id'];
                $_SESSION['user_nom'] = $user['nom'];
                // Ajout de la sause du prenom ( Hajer)
                $_SESSION['user_prenom'] = $user['prenom'];
                $_SESSION['user_email'] = $user['email'];
                // recuperer le role de l'utilisateur (users / admin)
                $_SESSION['user_role'] = $user['role'];
                
                $nom_complet = trim($user['prenom'] . ' ' . $user['nom']);
                set_flash('success', 'Connexion réussie ! Bienvenue ' . $nom_complet . ' !');
                
                // redirection vers la page demandee ou le profil par defaut
                redirect($redirect_after_login);
            } else {
                set_flash('error', 'Email ou mot de passe incorrect.');
            }
        }
    }
    
    load_view_with_layout('auth/login', $data);
}

/**
 * Page d'inscription
 */
function auth_register() {
    // Rediriger si déjà connecté
    if (is_logged_in()) {
        redirect('home');
    }
    
    $data = [
        'title' => 'Inscription'
    ];
    
    if (is_post()) {

        $nom = trim(post('nom'));
        $prenom = trim(post('prenom'));
        $email = trim(strtolower(post('email')));
        $password = post('password');
        $confirm_password = post('confirm_password');
        
        $errors = [];
        
        
        if (empty($nom) || empty($prenom) || empty($email) || empty($password))  {
            set_flash('error', 'Tous les champs sont obligatoires.');
        } elseif (!validate_email($email)) {
            set_flash('error', 'Adresse email invalide.');
        } elseif (strlen($password) < 6) {
            set_flash('error', 'Le mot de passe doit contenir au moins 6 caractères.');
        } elseif ($password !== $confirm_password) {
            set_flash('error', 'Les mots de passe ne correspondent pas.');
        } elseif (get_user_by_email($email)) {
            set_flash('error', 'Cette adresse email est déjà utilisée.');
        } else {
            // Créer l'utilisateur
            $user_id = create_user($nom, $email, $password, $prenom); // Ajout de la saisie du prenom (HAJER)
            
            if ($user_id) {
                set_flash('success', 'Inscription réussie ! Vous pouvez maintenant vous connecter.');
                redirect('auth/login');
            } else {
                set_flash('error', 'Erreur lors de l\'inscription.');
            }
        }
    }
    
    load_view_with_layout('auth/register', $data);
}

/**
 * Déconnexion
 */
function auth_logout() {
    logout();
} 