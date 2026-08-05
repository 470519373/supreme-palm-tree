import os
import sqlite3
import time
import hmac
import secrets
import json
from flask import Flask, request, jsonify, send_file, render_template, abort, session, redirect, url_for
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
DB_PATH = os.path.join(BASE_DIR, 'knowledge.db')
SECRET_KEY_FILE = os.path.join(BASE_DIR, '.secret_key')

def load_or_create_secret_key():
    if os.path.exists(SECRET_KEY_FILE):
        with open(SECRET_KEY_FILE, 'r') as f:
            return f.read().strip()
    else:
        key = secrets.token_hex(32)
        with open(SECRET_KEY_FILE, 'w') as f:
            f.write(key)
        try:
            import stat
            os.chmod(SECRET_KEY_FILE, stat.S_IRUSR | stat.S_IWUSR)
        except Exception:
            pass
        return key

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = None
app.secret_key = load_or_create_secret_key()
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)

ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'admin123')

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

ALLOWED_EXTENSIONS = {
    'txt', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
    'zip', 'rar', '7z', 'jpg', 'jpeg', 'png', 'gif', 'mp4', 'mp3',
    'csv', 'md', 'rtf'
}

CATEGORIES = [
    '方案资料', '客户信息与反馈', '产品事件', '经验分享', '创意灵感', '其他'
]

PROJECT_TEAMS = [
    '客户一群', '客户二群', '客户三群', '客户四群',
    '客户五群', '客户六群', '媒介组', '内容运营组', '策划组', 'AI研究组'
]

def sanitize_filename(filename):
    name = os.path.basename(filename.replace('\\', '/'))
    for char in '<>:"/\\|?*':
        name = name.replace(char, '_')
    if not name or not any(c.isalnum() for c in name):
        name = 'unnamed'
    return name[:200]

def get_file_path(filename):
    return os.path.join(UPLOAD_FOLDER, filename)

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            project_team TEXT NOT NULL,
            product_name TEXT NOT NULL,
            description TEXT,
            tags TEXT,
            filename TEXT,
            original_filename TEXT,
            file_size INTEGER,
            upload_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    cursor = conn.execute("PRAGMA table_info(documents)")
    columns = {row['name'] for row in cursor.fetchall()}
    
    # Migrate old column names
    if 'customer' in columns and 'product_name' not in columns:
        conn.execute('ALTER TABLE documents RENAME COLUMN customer TO product_name')
    
    # Migrate category name
    old_categories = conn.execute("SELECT DISTINCT category FROM documents").fetchall()
    for row in old_categories:
        if row['category'] == '客户信息':
            conn.execute("UPDATE documents SET category = '客户信息与反馈' WHERE category = '客户信息'")
    
    conn.commit()
    conn.close()

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('is_admin'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        password = request.form.get('password', '')
        if hmac.compare_digest(password, ADMIN_PASSWORD):
            session['is_admin'] = True
            session.permanent = True
            return redirect(url_for('admin'))
        return render_template('admin_login.html', error='密码错误，请重试')
    return render_template('admin_login.html', error=None)

@app.route('/admin/logout')
def admin_logout():
    session.pop('is_admin', None)
    return redirect(url_for('admin_login'))

@app.route('/')
def index():
    return render_template('upload.html', categories=CATEGORIES, project_teams=PROJECT_TEAMS)

@app.route('/admin')
@admin_required
def admin():
    return render_template('admin.html', categories=CATEGORIES, project_teams=PROJECT_TEAMS)

@app.route('/api/upload', methods=['POST'])
def upload():
    title = request.form.get('title', '').strip()
    category = request.form.get('category', '').strip()
    project_team = request.form.get('project_team', '').strip()
    product_name = request.form.get('product_name', '').strip()
    description = request.form.get('description', '').strip()
    tags = request.form.get('tags', '').strip()
    
    if not all([title, category, project_team, product_name]):
        return jsonify({'error': '请填写所有必填字段'}), 400
    
    if category not in CATEGORIES:
        return jsonify({'error': '无效的资料类型'}), 400
    
    if project_team not in PROJECT_TEAMS:
        return jsonify({'error': '无效的项目组'}), 400
    
    # Collect files (may have multiple, or none for pure text)
    files = request.files.getlist('file')
    valid_files = [f for f in files if f.filename and f.filename.strip()]
    
    # If no files uploaded, require description to have content
    if not valid_files and not description:
        return jsonify({'error': '请上传文件或填写简要描述，至少提供其中一项'}), 400
    
    # Validate all files
    for f in valid_files:
        if not allowed_file(f.filename):
            return jsonify({'error': f'文件 "{f.filename}" 格式不支持，允许的格式：{", ".join(sorted(ALLOWED_EXTENSIONS))}'}), 400
    
    timestamp = int(time.time())
    doc_ids = []
    conn = get_db()
    
    for f in valid_files:
        original_name = sanitize_filename(f.filename)
        name_without_ext, ext = os.path.splitext(original_name)
        unique_filename = f"{timestamp}_{name_without_ext}{ext}"
        
        counter = 1
        final_filename = unique_filename
        while os.path.exists(get_file_path(final_filename)):
            final_filename = f"{timestamp}_{name_without_ext}_{counter}{ext}"
            counter += 1
        
        file_path = get_file_path(final_filename)
        f.save(file_path)
        file_size = os.path.getsize(file_path)
        
        cursor = conn.execute('''
            INSERT INTO documents (title, category, project_team, product_name, description, tags, filename, original_filename, file_size)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (title, category, project_team, product_name, description, tags, final_filename, original_name, file_size))
        doc_ids.append(cursor.lastrowid)
    
    # If no files, create a pure-text record
    if not valid_files:
        cursor = conn.execute('''
            INSERT INTO documents (title, category, project_team, product_name, description, tags, filename, original_filename, file_size)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (title, category, project_team, product_name, description, tags, '', '', 0))
        doc_ids.append(cursor.lastrowid)
    
    conn.commit()
    conn.close()
    
    msg = '上传成功'
    if len(doc_ids) > 1:
        msg = f'成功上传 {len(doc_ids)} 个文件'
    elif not valid_files:
        msg = '资料提交成功（纯文字）'
    
    return jsonify({'success': True, 'ids': doc_ids, 'message': msg})

@app.route('/api/documents')
@admin_required
def get_documents():
    search = request.args.get('search', '').strip()
    category = request.args.get('category', '').strip()
    project_team = request.args.get('project_team', '').strip()
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    
    query = 'SELECT * FROM documents WHERE 1=1'
    params = []
    
    if search:
        query += ' AND (title LIKE ? OR product_name LIKE ? OR tags LIKE ?)'
        search_pattern = f'%{search}%'
        params.extend([search_pattern, search_pattern, search_pattern])
    
    if category:
        query += ' AND category = ?'
        params.append(category)
    
    if project_team:
        query += ' AND project_team = ?'
        params.append(project_team)
    
    query += ' ORDER BY upload_time DESC'
    
    count_query = query.replace('SELECT *', 'SELECT COUNT(*)')
    conn = get_db()
    total = conn.execute(count_query, params).fetchone()[0]
    
    offset = (page - 1) * per_page
    query += ' LIMIT ? OFFSET ?'
    params.extend([per_page, offset])
    
    rows = conn.execute(query, params).fetchall()
    conn.close()
    
    documents = []
    for row in rows:
        doc = dict(row)
        doc['upload_time'] = doc['upload_time'] if doc['upload_time'] else ''
        doc['has_file'] = bool(doc['filename']) and doc['filename'] != ''
        if doc['file_size']:
            if doc['file_size'] < 1024:
                doc['file_size_display'] = f"{doc['file_size']} B"
            elif doc['file_size'] < 1024 * 1024:
                doc['file_size_display'] = f"{doc['file_size'] / 1024:.1f} KB"
            elif doc['file_size'] < 1024 * 1024 * 1024:
                doc['file_size_display'] = f"{doc['file_size'] / (1024 * 1024):.1f} MB"
            else:
                doc['file_size_display'] = f"{doc['file_size'] / (1024 * 1024 * 1024):.1f} GB"
        else:
            doc['file_size_display'] = '纯文字'
        documents.append(doc)
    
    return jsonify({
        'total': total,
        'page': page,
        'per_page': per_page,
        'total_pages': max(1, (total + per_page - 1) // per_page),
        'documents': documents
    })

@app.route('/api/documents/<int:doc_id>')
@admin_required
def get_document(doc_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM documents WHERE id = ?', (doc_id,)).fetchone()
    conn.close()
    
    if not row:
        return jsonify({'error': '资料不存在'}), 404
    
    doc = dict(row)
    return jsonify(doc)

@app.route('/api/documents/<int:doc_id>/download')
def download_document(doc_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM documents WHERE id = ?', (doc_id,)).fetchone()
    conn.close()
    
    if not row:
        abort(404)
    
    if not row['filename']:
        abort(404)
    
    file_path = get_file_path(row['filename'])
    if not os.path.exists(file_path):
        abort(404)
    
    return send_file(
        file_path,
        as_attachment=True,
        download_name=row['original_filename']
    )

@app.route('/api/documents/<int:doc_id>', methods=['DELETE'])
@admin_required
def delete_document(doc_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM documents WHERE id = ?', (doc_id,)).fetchone()
    
    if not row:
        conn.close()
        return jsonify({'error': '资料不存在'}), 404
    
    file_to_delete = row['filename'] if row['filename'] else None
    conn.execute('DELETE FROM documents WHERE id = ?', (doc_id,))
    conn.commit()
    conn.close()
    
    if file_to_delete:
        file_path = get_file_path(file_to_delete)
        if os.path.exists(file_path):
            try:
                os.remove(file_path)
            except Exception:
                pass
    
    return jsonify({'success': True, 'message': '删除成功'})

@app.route('/api/project_teams')
@admin_required
def get_project_teams():
    return jsonify(PROJECT_TEAMS)

if __name__ == '__main__':
    init_db()
    print("=" * 50)
    print("  知识库资料收集系统已启动")
    print("  上传页面: http://localhost:5000")
    print("  管理入口: http://localhost:5000/admin/login")
    print("=" * 50)
    app.run(host='0.0.0.0', port=5000, debug=False)
