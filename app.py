import sqlite3
import os
from flask import Flask, render_template, request, jsonify
from urllib.parse import urlparse

app = Flask(__name__)
DB_PATH = 'phishing_db.sqlite'

def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA synchronous=NORMAL')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    # สร้างตารางถ้ายังไม่มี
    cursor.execute('''CREATE TABLE IF NOT EXISTS blacklists (
        id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, threat_level TEXT, 
        source TEXT, category TEXT DEFAULT 'Unknown', timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS safelists (
        id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, site_name TEXT, 
        is_official INTEGER DEFAULT 1, verified_by TEXT DEFAULT 'System', timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    conn.commit()
    conn.close()

init_db()

SUSPICIOUS_KEYWORDS = ['login', 'verify', 'bank', 'secure', 'update', 'account', 'signin', 'wallet', 'service']

def ai_analyze_and_store(url):
    is_dangerous = any(k in url.lower() for k in SUSPICIOUS_KEYWORDS)
    if not is_dangerous: return None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('INSERT OR IGNORE INTO blacklists (url, threat_level, source, category) VALUES (?, ?, ?, ?)',
                       (url, 'High', 'AI-Scanner', 'Phishing-Attempt'))
        conn.commit()
        cursor.execute('SELECT url, threat_level, source, category FROM blacklists WHERE url = ?', (url,))
        row = cursor.fetchone()
        conn.close()
        return dict(row)
    except: return None

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    data = request.json
    url = data.get('url', '').strip()
    if not url: return jsonify({'status': 'error', 'message': 'กรุณากรอก URL'}), 400

    # 1. สกัด Domain ให้สะอาด (เป๊ะขึ้น)
    try:
        parsed_url = urlparse(url if '://' in url else 'http://' + url)
        raw_netloc = parsed_url.netloc.lower()
        # ตัด www. ออกและเอาเฉพาะ domain หลัก
        domain_to_check = raw_netloc.replace('www.', '')
    except:
        domain_to_check = url.lower()

    conn = get_db_connection()
    cursor = conn.cursor()

    # 2. ตรวจสอบ SAFELIST (แก้ตรรกะ LIKE ให้ไม่เพี้ยน)
    # เราจะเช็คว่า domain_to_check ตรงกับ URL ใน DB (ที่ตัด protocol ออกแล้ว) แบบเป๊ะๆ
    cursor.execute('''
        SELECT site_name, url FROM safelists 
        WHERE ? = REPLACE(REPLACE(REPLACE(url, 'https://', ''), 'http://', ''), 'www.', '')
        OR ? LIKE '%.' || REPLACE(REPLACE(REPLACE(url, 'https://', ''), 'http://', ''), 'www.', '')
    ''', (domain_to_check, domain_to_check))
    
    safe_found = cursor.fetchone()
    
    if safe_found:
        conn.close()
        return jsonify({
            'status': 'safe',
            'message': f"✅ เว็บไซต์นี้ปลอดภัย: {safe_found['site_name']} (Official Link)"
        })

    # 3. ตรวจสอบ BLACKLIST
    cursor.execute('SELECT url, threat_level, source, category FROM blacklists WHERE url LIKE ?', (f'%{domain_to_check}%',))
    black_found = cursor.fetchone()
    
    if black_found:
        target_brand = black_found['source']
        official_url = ""
        if target_brand and target_brand != "Unknown":
            cursor.execute('SELECT url FROM safelists WHERE site_name LIKE ? LIMIT 1', (f'%{target_brand}%',))
            official = cursor.fetchone()
            if official: official_url = official['url']
        
        conn.close()
        return jsonify({
            'status': 'warning',
            'message': f"⚠️ ตรวจพบความเสี่ยง! อยู่ในฐานข้อมูลอันตราย",
            'details': {
                'fake_url': url, 'official_url': official_url, 'target_brand': target_brand,
                'category': black_found['category'], 'threat_level': black_found['threat_level']
            }
        })

    # 4. AI สแกน
    conn.close()
    ai_result = ai_analyze_and_store(url)
    if ai_result:
        return jsonify({
            'status': 'warning', 'message': '🚨 AI ตรวจพบพฤติกรรมสุ่มเสี่ยง!',
            'details': {
                'fake_url': url, 'official_url': "", 'target_brand': "Unknown (AI)",
                'category': ai_result['category'], 'threat_level': ai_result['threat_level']
            }
        })

    return jsonify({'status': 'safe', 'message': '✅ ยังไม่พบข้อมูลความเสี่ยง'})

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=10000)
