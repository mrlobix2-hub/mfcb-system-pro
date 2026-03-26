from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
import sqlite3, os, secrets, random
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'mfcb.sqlite3')

app = Flask(__name__)
app.secret_key = os.environ.get('MFCB_SECRET_KEY', secrets.token_hex(32))

DEFAULT_LOGIN_ID = 'MFCB0329'
DEFAULT_PASSWORD = '00447883169211@mfcb'


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def generate_unique(prefix, table):
    conn = get_db()
    cur = conn.cursor()
    while True:
        code = f"{prefix}-{random.randint(1000000, 9999999)}"
        row = cur.execute(f"SELECT 1 FROM {table} WHERE unique_id = ?", (code,)).fetchone()
        if not row:
            conn.close()
            return code


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapper


def current_user():
    if 'user_id' not in session:
        return None
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    conn.close()
    return user


@app.context_processor
def inject_helpers():
    return {
        'current_user': current_user(),
        'can_delete': session.get('can_delete', False)
    }


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'manager',
        can_delete INTEGER NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS people_matters (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        unique_id TEXT NOT NULL UNIQUE,
        person_name TEXT NOT NULL,
        phone TEXT,
        contact_mode TEXT,
        currency TEXT NOT NULL DEFAULT 'PKR',
        total_amount REAL NOT NULL DEFAULT 0,
        paid_amount REAL NOT NULL DEFAULT 0,
        remaining_amount REAL NOT NULL DEFAULT 0,
        payment_date TEXT,
        payment_method TEXT,
        transaction_id TEXT,
        has_case INTEGER NOT NULL DEFAULT 0,
        case_details TEXT,
        notes TEXT,
        created_by INTEGER,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS legal_expenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        unique_id TEXT NOT NULL UNIQUE,
        person_name TEXT NOT NULL,
        role_type TEXT,
        phone TEXT,
        case_purpose TEXT,
        currency TEXT NOT NULL DEFAULT 'PKR',
        amount_paid REAL NOT NULL DEFAULT 0,
        amount_pending REAL NOT NULL DEFAULT 0,
        payment_date TEXT,
        payment_method TEXT,
        transaction_id TEXT,
        notes TEXT,
        created_by INTEGER,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS risk_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        unique_id TEXT NOT NULL UNIQUE,
        person_name TEXT NOT NULL,
        phone TEXT,
        risk_level TEXT,
        background TEXT,
        notes TEXT,
        created_by INTEGER,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS visa_clients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        unique_id TEXT NOT NULL UNIQUE,
        client_name TEXT NOT NULL,
        phone TEXT,
        destination_country TEXT,
        case_type TEXT,
        stage TEXT,
        currency TEXT NOT NULL DEFAULT 'PKR',
        total_fee REAL NOT NULL DEFAULT 0,
        received_amount REAL NOT NULL DEFAULT 0,
        remaining_amount REAL NOT NULL DEFAULT 0,
        payment_date TEXT,
        payment_method TEXT,
        transaction_id TEXT,
        documents_available TEXT,
        notes TEXT,
        created_by INTEGER,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS personal_finance (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        unique_id TEXT NOT NULL UNIQUE,
        entry_type TEXT NOT NULL,
        relation_name TEXT NOT NULL,
        relation_type TEXT,
        category TEXT,
        currency TEXT NOT NULL DEFAULT 'PKR',
        amount REAL NOT NULL DEFAULT 0,
        payment_method TEXT,
        source_detail TEXT,
        date_of_entry TEXT,
        purpose TEXT,
        notes TEXT,
        created_by INTEGER,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS household_expenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        unique_id TEXT NOT NULL UNIQUE,
        expense_group TEXT NOT NULL,
        item_name TEXT NOT NULL,
        beneficiary TEXT,
        currency TEXT NOT NULL DEFAULT 'PKR',
        amount REAL NOT NULL DEFAULT 0,
        payment_method TEXT,
        expense_date TEXT,
        paid_status TEXT,
        source_of_funds TEXT,
        purpose TEXT,
        notes TEXT,
        created_by INTEGER,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS custom_tags (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tag_name TEXT NOT NULL UNIQUE,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)
    conn.commit()

    admin = cur.execute('SELECT * FROM users WHERE username = ?', (DEFAULT_LOGIN_ID,)).fetchone()
    if not admin:
        cur.execute(
            'INSERT INTO users (full_name, username, password_hash, role, can_delete) VALUES (?, ?, ?, ?, ?)',
            ('CEO / Director', DEFAULT_LOGIN_ID, generate_password_hash(DEFAULT_PASSWORD), 'admin', 1)
        )
        conn.commit()

    default_tags = ['Priority', 'Follow-up', 'Branch', 'Evidence', 'Urgent', 'Home', 'Family', 'Salary', 'Vehicle']
    for tag in default_tags:
        cur.execute('INSERT OR IGNORE INTO custom_tags (tag_name) VALUES (?)', (tag,))
    conn.commit()
    conn.close()


@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        conn = get_db()
        user = conn.execute('SELECT * FROM users WHERE username = ? AND is_active = 1', (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['role'] = user['role']
            session['can_delete'] = bool(user['can_delete'])
            session['full_name'] = user['full_name']
            return redirect(url_for('dashboard'))
        flash('Invalid login ID or password.', 'error')
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    stats = {
        'people_total': conn.execute('SELECT COALESCE(SUM(total_amount),0) FROM people_matters').fetchone()[0],
        'people_paid': conn.execute('SELECT COALESCE(SUM(paid_amount),0) FROM people_matters').fetchone()[0],
        'legal_paid': conn.execute('SELECT COALESCE(SUM(amount_paid),0) FROM legal_expenses').fetchone()[0],
        'visa_received': conn.execute('SELECT COALESCE(SUM(received_amount),0) FROM visa_clients').fetchone()[0],
        'personal_received': conn.execute("SELECT COALESCE(SUM(amount),0) FROM personal_finance WHERE entry_type = 'received'").fetchone()[0],
        'household_spent': conn.execute('SELECT COALESCE(SUM(amount),0) FROM household_expenses').fetchone()[0],
    }
    tables = {
        'people_matters': conn.execute('SELECT * FROM people_matters ORDER BY id DESC').fetchall(),
        'legal_expenses': conn.execute('SELECT * FROM legal_expenses ORDER BY id DESC').fetchall(),
        'risk_records': conn.execute('SELECT * FROM risk_records ORDER BY id DESC').fetchall(),
        'visa_clients': conn.execute('SELECT * FROM visa_clients ORDER BY id DESC').fetchall(),
        'personal_finance_rows': conn.execute('SELECT * FROM personal_finance ORDER BY id DESC').fetchall(),
        'household_expenses_rows': conn.execute('SELECT * FROM household_expenses ORDER BY id DESC').fetchall(),
        'custom_tags': conn.execute('SELECT * FROM custom_tags ORDER BY tag_name ASC').fetchall(),
        'users': conn.execute('SELECT id, full_name, username, role, can_delete, is_active FROM users ORDER BY id ASC').fetchall(),
    }
    conn.close()
    return render_template('dashboard.html', stats=stats, **tables)


@app.route('/people-matters/save', methods=['POST'])
@login_required
def save_people_matters():
    conn = get_db()
    data_id = request.form.get('id')
    total = float(request.form.get('total_amount') or 0)
    paid = float(request.form.get('paid_amount') or 0)
    remaining = total - paid
    values = (
        request.form.get('person_name', '').strip(),
        request.form.get('phone', '').strip(),
        request.form.get('contact_mode', '').strip(),
        request.form.get('currency', 'PKR').strip(),
        total, paid, remaining,
        request.form.get('payment_date', '').strip(),
        request.form.get('payment_method', '').strip(),
        request.form.get('transaction_id', '').strip(),
        1 if request.form.get('has_case') == 'on' else 0,
        request.form.get('case_details', '').strip(),
        request.form.get('notes', '').strip(),
    )
    if data_id:
        conn.execute('UPDATE people_matters SET person_name=?, phone=?, contact_mode=?, currency=?, total_amount=?, paid_amount=?, remaining_amount=?, payment_date=?, payment_method=?, transaction_id=?, has_case=?, case_details=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?', values + (data_id,))
        flash('People matter record updated successfully.', 'success')
    else:
        unique_id = generate_unique('PM', 'people_matters')
        conn.execute('INSERT INTO people_matters (unique_id, person_name, phone, contact_mode, currency, total_amount, paid_amount, remaining_amount, payment_date, payment_method, transaction_id, has_case, case_details, notes, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (unique_id,) + values + (session['user_id'],))
        flash('People matter record saved successfully.', 'success')
    conn.commit(); conn.close()
    return redirect(url_for('dashboard'))


@app.route('/legal-expenses/save', methods=['POST'])
@login_required
def save_legal_expenses():
    conn = get_db()
    data_id = request.form.get('id')
    values = (
        request.form.get('person_name', '').strip(),
        request.form.get('role_type', '').strip(),
        request.form.get('phone', '').strip(),
        request.form.get('case_purpose', '').strip(),
        request.form.get('currency', 'PKR').strip(),
        float(request.form.get('amount_paid') or 0),
        float(request.form.get('amount_pending') or 0),
        request.form.get('payment_date', '').strip(),
        request.form.get('payment_method', '').strip(),
        request.form.get('transaction_id', '').strip(),
        request.form.get('notes', '').strip(),
    )
    if data_id:
        conn.execute('UPDATE legal_expenses SET person_name=?, role_type=?, phone=?, case_purpose=?, currency=?, amount_paid=?, amount_pending=?, payment_date=?, payment_method=?, transaction_id=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?', values + (data_id,))
        flash('Legal or expense record updated successfully.', 'success')
    else:
        unique_id = generate_unique('LG', 'legal_expenses')
        conn.execute('INSERT INTO legal_expenses (unique_id, person_name, role_type, phone, case_purpose, currency, amount_paid, amount_pending, payment_date, payment_method, transaction_id, notes, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (unique_id,) + values + (session['user_id'],))
        flash('Legal or expense record saved successfully.', 'success')
    conn.commit(); conn.close()
    return redirect(url_for('dashboard'))


@app.route('/risk-records/save', methods=['POST'])
@login_required
def save_risk_records():
    conn = get_db()
    data_id = request.form.get('id')
    values = (
        request.form.get('person_name', '').strip(),
        request.form.get('phone', '').strip(),
        request.form.get('risk_level', '').strip(),
        request.form.get('background', '').strip(),
        request.form.get('notes', '').strip(),
    )
    if data_id:
        conn.execute('UPDATE risk_records SET person_name=?, phone=?, risk_level=?, background=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?', values + (data_id,))
        flash('Risk record updated successfully.', 'success')
    else:
        unique_id = generate_unique('RSK', 'risk_records')
        conn.execute('INSERT INTO risk_records (unique_id, person_name, phone, risk_level, background, notes, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)', (unique_id,) + values + (session['user_id'],))
        flash('Risk record saved successfully.', 'success')
    conn.commit(); conn.close()
    return redirect(url_for('dashboard'))


@app.route('/visa-clients/save', methods=['POST'])
@login_required
def save_visa_clients():
    conn = get_db()
    data_id = request.form.get('id')
    total = float(request.form.get('total_fee') or 0)
    received = float(request.form.get('received_amount') or 0)
    remaining = total - received
    values = (
        request.form.get('client_name', '').strip(),
        request.form.get('phone', '').strip(),
        request.form.get('destination_country', '').strip(),
        request.form.get('case_type', '').strip(),
        request.form.get('stage', '').strip(),
        request.form.get('currency', 'PKR').strip(),
        total, received, remaining,
        request.form.get('payment_date', '').strip(),
        request.form.get('payment_method', '').strip(),
        request.form.get('transaction_id', '').strip(),
        request.form.get('documents_available', '').strip(),
        request.form.get('notes', '').strip(),
    )
    if data_id:
        conn.execute('UPDATE visa_clients SET client_name=?, phone=?, destination_country=?, case_type=?, stage=?, currency=?, total_fee=?, received_amount=?, remaining_amount=?, payment_date=?, payment_method=?, transaction_id=?, documents_available=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?', values + (data_id,))
        flash('Visa client record updated successfully.', 'success')
    else:
        unique_id = generate_unique('VSA', 'visa_clients')
        conn.execute('INSERT INTO visa_clients (unique_id, client_name, phone, destination_country, case_type, stage, currency, total_fee, received_amount, remaining_amount, payment_date, payment_method, transaction_id, documents_available, notes, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (unique_id,) + values + (session['user_id'],))
        flash('Visa client record saved successfully.', 'success')
    conn.commit(); conn.close()
    return redirect(url_for('dashboard'))


@app.route('/personal-finance/save', methods=['POST'])
@login_required
def save_personal_finance():
    conn = get_db()
    data_id = request.form.get('id')
    values = (
        request.form.get('entry_type', 'given').strip(),
        request.form.get('relation_name', '').strip(),
        request.form.get('relation_type', '').strip(),
        request.form.get('category', '').strip(),
        request.form.get('currency', 'PKR').strip(),
        float(request.form.get('amount') or 0),
        request.form.get('payment_method', '').strip(),
        request.form.get('source_detail', '').strip(),
        request.form.get('date_of_entry', '').strip(),
        request.form.get('purpose', '').strip(),
        request.form.get('notes', '').strip(),
    )
    if data_id:
        conn.execute('UPDATE personal_finance SET entry_type=?, relation_name=?, relation_type=?, category=?, currency=?, amount=?, payment_method=?, source_detail=?, date_of_entry=?, purpose=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?', values + (data_id,))
        flash('Personal finance record updated successfully.', 'success')
    else:
        unique_id = generate_unique('PF', 'personal_finance')
        conn.execute('INSERT INTO personal_finance (unique_id, entry_type, relation_name, relation_type, category, currency, amount, payment_method, source_detail, date_of_entry, purpose, notes, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (unique_id,) + values + (session['user_id'],))
        flash('Personal finance record saved successfully.', 'success')
    conn.commit(); conn.close()
    return redirect(url_for('dashboard'))


@app.route('/household-expenses/save', methods=['POST'])
@login_required
def save_household_expenses():
    conn = get_db()
    data_id = request.form.get('id')
    values = (
        request.form.get('expense_group', '').strip(),
        request.form.get('item_name', '').strip(),
        request.form.get('beneficiary', '').strip(),
        request.form.get('currency', 'PKR').strip(),
        float(request.form.get('amount') or 0),
        request.form.get('payment_method', '').strip(),
        request.form.get('expense_date', '').strip(),
        request.form.get('paid_status', '').strip(),
        request.form.get('source_of_funds', '').strip(),
        request.form.get('purpose', '').strip(),
        request.form.get('notes', '').strip(),
    )
    if data_id:
        conn.execute('UPDATE household_expenses SET expense_group=?, item_name=?, beneficiary=?, currency=?, amount=?, payment_method=?, expense_date=?, paid_status=?, source_of_funds=?, purpose=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?', values + (data_id,))
        flash('Household expense record updated successfully.', 'success')
    else:
        unique_id = generate_unique('HME', 'household_expenses')
        conn.execute('INSERT INTO household_expenses (unique_id, expense_group, item_name, beneficiary, currency, amount, payment_method, expense_date, paid_status, source_of_funds, purpose, notes, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (unique_id,) + values + (session['user_id'],))
        flash('Household expense record saved successfully.', 'success')
    conn.commit(); conn.close()
    return redirect(url_for('dashboard'))


@app.route('/custom-tags/save', methods=['POST'])
@login_required
def save_custom_tags():
    tag_name = request.form.get('tag_name', '').strip()
    if tag_name:
        conn = get_db()
        conn.execute('INSERT OR IGNORE INTO custom_tags (tag_name) VALUES (?)', (tag_name,))
        conn.commit(); conn.close()
        flash('Custom tag saved successfully.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/users/save', methods=['POST'])
@login_required
def save_users():
    if session.get('role') != 'admin':
        flash('Only the administrator can manage users.', 'error')
        return redirect(url_for('dashboard'))
    conn = get_db()
    data_id = request.form.get('id')
    full_name = request.form.get('full_name', '').strip()
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    role = request.form.get('role', 'manager').strip()
    can_delete = 1 if request.form.get('can_delete') == 'yes' else 0
    is_active = 1 if request.form.get('is_active') == 'yes' else 0
    if data_id:
        existing = conn.execute('SELECT * FROM users WHERE id = ?', (data_id,)).fetchone()
        if existing:
            password_hash = existing['password_hash'] if not password else generate_password_hash(password)
            conn.execute('UPDATE users SET full_name=?, username=?, password_hash=?, role=?, can_delete=?, is_active=? WHERE id=?', (full_name, username, password_hash, role, can_delete, is_active, data_id))
            flash('User updated successfully.', 'success')
    else:
        conn.execute('INSERT INTO users (full_name, username, password_hash, role, can_delete, is_active) VALUES (?, ?, ?, ?, ?, ?)', (full_name, username, generate_password_hash(password), role, can_delete, is_active))
        flash('User created successfully.', 'success')
    conn.commit(); conn.close()
    return redirect(url_for('dashboard'))


@app.route('/delete/<table>/<int:row_id>', methods=['POST'])
@login_required
def delete_row(table, row_id):
    allowed = {
        'people_matters': 'people_matters',
        'legal_expenses': 'legal_expenses',
        'risk_records': 'risk_records',
        'visa_clients': 'visa_clients',
        'personal_finance': 'personal_finance',
        'household_expenses': 'household_expenses',
        'custom_tags': 'custom_tags',
        'users': 'users'
    }
    if not session.get('can_delete'):
        flash('You do not have delete permission.', 'error')
        return redirect(url_for('dashboard'))
    if table == 'users' and session.get('role') != 'admin':
        flash('Only the administrator can delete users.', 'error')
        return redirect(url_for('dashboard'))
    real_table = allowed.get(table)
    if not real_table:
        flash('Invalid delete request.', 'error')
        return redirect(url_for('dashboard'))
    conn = get_db()
    conn.execute(f'DELETE FROM {real_table} WHERE id = ?', (row_id,))
    conn.commit(); conn.close()
    flash('Record deleted successfully.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/api/record/<table>/<int:row_id>')
@login_required
def get_record(table, row_id):
    allowed = {
        'people_matters': 'people_matters',
        'legal_expenses': 'legal_expenses',
        'risk_records': 'risk_records',
        'visa_clients': 'visa_clients',
        'personal_finance': 'personal_finance',
        'household_expenses': 'household_expenses',
        'users': 'users'
    }
    real_table = allowed.get(table)
    if not real_table:
        return jsonify({'error': 'Invalid table'}), 400
    conn = get_db()
    row = conn.execute(f'SELECT * FROM {real_table} WHERE id = ?', (row_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({'error': 'Not found'}), 404
    return jsonify(dict(row))


if __name__ == '__main__':
    init_db()
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=False, host='0.0.0.0', port=port)
