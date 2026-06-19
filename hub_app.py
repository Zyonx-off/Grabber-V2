import sqlite3
from flask import Flask, render_template, request, redirect, flash, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)   
app.secret_key = "mikylegoat" # Protège les sessions de merde

DB_FILE = "hub_central.db"

def init_db():
    """Initialise la base de données centrale avec les utilisateurs et les codes d'accès."""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    # Table des membres du Hub
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS membres (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'membre'
        )
    ''')
    
    # Table des codes d'accès (Invitations)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS codes_acces (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            utilise INTEGER DEFAULT 0, -- 0 = Libre, 1 = Déjà utilisé
            attribue_a TEXT -- Pour savoir qui a utilisé ce code
        )
    ''')
    
    # --- BONUS DE SÉCURITÉ / SCRIPT D'ADMIN ---
    # Si la table est vide, on crée un code de test par défaut : "HUB-TEST-2026"
    cursor.execute("SELECT COUNT(*) FROM codes_acces")
    if cursor.fetchone()[0] == 0:
        cursor.execute("INSERT INTO codes_acces (code) VALUES (?)", ("HUB-TEST-2026",))
        print(" [INFO] Base créée. Code d'invitation de test généré : HUB-TEST-2026")
        
    conn.commit()
    conn.close()

# Initialisation de la base au démarrage du serveur
init_db()

# ==========================================
#              ROUTES DU HUB
# ==========================================

@app.route('/')
def hub_index():
    """Page d'accueil du Hub (accessible uniquement si connecté)."""
    if 'username' not in session:
        return redirect('/login')
    return render_template('index.html', username=session['username'])

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Connexion classique au Hub."""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute('SELECT password FROM membres WHERE username = ?', (username,))
        user = cursor.fetchone()
        conn.close()
        
        if user and check_password_hash(user[0], password):
            session['username'] = username
            return redirect('/')
        else:
            flash("Identifiants incorrects !", "error")
            
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Inscription obligatoirement soumise à la validation d'un code secret."""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        code_invitation = request.form['code_invitation'].strip()
        
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        
        # 1. On vérifie si le code existe et est encore valide
        cursor.execute('SELECT id, utilise FROM codes_acces WHERE code = ?', (code_invitation,))
        result_code = cursor.fetchone()
        
        if not result_code:
            flash("Code d'accès invalide ! Demande un code à l'administrateur.", "error")
            conn.close()
            return redirect('/register')
            
        if result_code[1] == 1:
            flash("Ce code d'accès a déjà été utilisé !", "error")
            conn.close()
            return redirect('/register')
            
        # 2. Le code est bon, on tente d'inscrire l'utilisateur
        hashed_password = generate_password_hash(password)
        try:
            cursor.execute('INSERT INTO membres (username, password) VALUES (?, ?)', (username, hashed_password))
            
            # 3. On marque le code comme utilisé pour qu'il ne serve plus
            cursor.execute('UPDATE codes_acces SET utilise = 1, attribue_a = ? WHERE id = ?', (username, result_code[0]))
            
            conn.commit()
            flash("Compte créé avec succès ! Tu peux te connecter.", "success")
            conn.close()
            return redirect('/login')
            
        except sqlite3.IntegrityError:
            flash("Ce nom d'utilisateur est déjà pris !", "error")
            conn.close()
            return redirect('/register')
            
    return render_template('register.html')

@app.route('/logout')
def logout():
    """Déconnexion."""
    session.clear()
    return redirect('/login')

if __name__ == '__main__':
    # Lance l'application sur le port 5000
    app.run(debug=True, port=5000)
