import os
import sqlite3

import bcrypt
from dotenv import load_dotenv
from flask import Flask, request, session


load_dotenv()  

app = Flask(__name__)

# [FIX V01] — Segredo carregado de variável de ambiente, nunca hardcoded.
# Gere uma chave segura com: python -c "import secrets; print(secrets.token_hex(32))"
# e salve no arquivo .env como: SECRET_KEY=<valor_gerado>
app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "SECRET_KEY não definida. Crie um arquivo .env com SECRET_KEY=<chave_segura>."
    )

# [FIX V05] — Configurações seguras de sessão e cookies
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,   # JavaScript não acessa o cookie (proteção XSS)
    SESSION_COOKIE_SECURE=False,    # Alterar para True em produção com HTTPS
    SESSION_COOKIE_SAMESITE="Lax",  # Proteção contra CSRF
    DEBUG=False,                    
)




def get_db():
    """Retorna uma conexão com row_factory para acesso por nome de coluna."""
    conn = sqlite3.connect("banco.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """
    Cria as tabelas e insere um usuário de teste (se ainda não existir).
    Senha de teste: 'senha123'  →  armazenada com bcrypt.
    """
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT    NOT NULL UNIQUE,
            password TEXT    NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS contas (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            saldo   REAL    NOT NULL DEFAULT 0.0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Usuário de teste — criado apenas se não existir
    cursor.execute("SELECT id FROM users WHERE username = ?", ("alice",))
    if not cursor.fetchone():
        senha_hash = bcrypt.hashpw("senha123".encode(), bcrypt.gensalt())
        cursor.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            ("alice", senha_hash),
        )
        user_id = cursor.lastrowid
        cursor.execute(
            "INSERT INTO contas (user_id, saldo) VALUES (?, ?)",
            (user_id, 1000.00),
        )

    cursor.execute("SELECT id FROM users WHERE username = ?", ("bob",))
    if not cursor.fetchone():
        senha_hash = bcrypt.hashpw("senha456".encode(), bcrypt.gensalt())
        cursor.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            ("bob", senha_hash),
        )
        user_id = cursor.lastrowid
        cursor.execute(
            "INSERT INTO contas (user_id, saldo) VALUES (?, ?)",
            (user_id, 500.00),
        )

    conn.commit()
    conn.close()


# ─────────────────────────────────────────────────────────────────────────────
# ROTA: /login
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/login", methods=["POST"])
def login():
    """
    Autenticação segura.

    Correções aplicadas:
      [FIX V02] Senha verificada com bcrypt.checkpw() — nunca MD5.
      [FIX V03] Query parametrizada com ? — nunca concatenação de strings.
    """
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    # Validação básica de entrada
    if not username or not password:
        return "Usuário e senha são obrigatórios.", 400

    conn = get_db()
    cursor = conn.cursor()

    # [FIX V03] — Prepared statement: o valor de 'username' é passado como
    # parâmetro separado. O banco trata como dado, nunca como código SQL.
    cursor.execute(
        "SELECT id, username, password FROM users WHERE username = ?",
        (username,),  
    )
    user = cursor.fetchone()
    conn.close()

    # [FIX V02] — bcrypt.checkpw() compara de forma segura e constante,
    # resistindo a timing attacks.
    if user and bcrypt.checkpw(password.encode(), user["password"]):
        session.clear()
        session["user_id"]  = user["id"]
        session["username"] = user["username"]
        return f"Bem-vindo, {user['username']}! Login realizado com sucesso.", 200

    
    return "Usuário ou senha inválidos.", 401


# ─────────────────────────────────────────────────────────────────────────────
# ROTA: /transferir
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/transferir", methods=["POST"])
def transferir():
    """
    Transferência bancária segura.

    Correções aplicadas:
      [FIX V04] id_origem obtido da sessão do servidor — nunca do formulário.
                Um usuário não autenticado recebe 401.
                Um usuário autenticado só pode transferir da própria conta.
      [FIX V03] Todas as queries usam parâmetros — sem concatenação.
    """

    # [FIX V04] — Verifica autenticação via sessão do servidor.
    if "user_id" not in session:
        return "Não autenticado. Faça login primeiro.", 401

    # [FIX V04] — id_origem 
    id_origem = session["user_id"]

    id_destino = request.form.get("id_destino", "").strip()
    valor_str  = request.form.get("valor", "").strip()

    # Validação de entradas
    if not id_destino or not valor_str:
        return "id_destino e valor são obrigatórios.", 400

    try:
        id_destino = int(id_destino)
        valor      = float(valor_str)
    except ValueError:
        return "id_destino deve ser inteiro e valor deve ser numérico.", 400

    if valor <= 0:
        return "O valor da transferência deve ser positivo.", 400

    if id_destino == id_origem:
        return "Conta de origem e destino não podem ser iguais.", 400

    conn = get_db()
    cursor = conn.cursor()

    # Verificar saldo da conta de origem (sempre associada ao usuário da sessão)
    cursor.execute(
        "SELECT saldo FROM contas WHERE user_id = ?",
        (id_origem,),
    )
    conta_origem = cursor.fetchone()

    if not conta_origem:
        conn.close()
        return "Conta de origem não encontrada.", 404

    if conta_origem["saldo"] < valor:
        conn.close()
        return "Saldo insuficiente.", 422

    # Verificar existência da conta destino
    cursor.execute(
        "SELECT saldo FROM contas WHERE user_id = ?",
        (id_destino,),
    )
    conta_destino = cursor.fetchone()

    if not conta_destino:
        conn.close()
        return "Conta de destino não encontrada.", 404

    # Executar a transferência de forma atômica
    try:
        cursor.execute(
            "UPDATE contas SET saldo = saldo - ? WHERE user_id = ?",
            (valor, id_origem),
        )
        cursor.execute(
            "UPDATE contas SET saldo = saldo + ? WHERE user_id = ?",
            (valor, id_destino),
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        conn.close()
        return "Erro interno durante a transferência.", 500

    conn.close()
    return (
        f"Transferência de R${valor:.2f} realizada da conta {id_origem} "
        f"para a conta {id_destino} com sucesso."
    ), 200


# ─────────────────────────────────────────────────────────────────────────────
# ROTA: /logout
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return "Sessão encerrada.", 200


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()

    # [FIX V05] — debug=False sempre.
    # host='127.0.0.1' garante que a app não fica exposta na rede local.
    # Para produção real, use Gunicorn:
    #   gunicorn -w 4 -b 127.0.0.1:5000 app_seguro:app
    app.run(debug=False, host="127.0.0.1", port=5000)
