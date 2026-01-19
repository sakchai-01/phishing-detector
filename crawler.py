
import requests
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

DB_PATH = 'phishing_db.sqlite'

# --- DB init with safe migration ---
def init_db():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.execute('PRAGMA journal_mode=WAL')
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(blacklists)")
    columns = [c[1] for c in cursor.fetchall()]

    if not columns:
        print("Creating new blacklists table...")
        cursor.execute('''
            CREATE TABLE blacklists (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT UNIQUE,
                threat_level TEXT,
                source TEXT,
                category TEXT DEFAULT 'Unknown',
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
    elif 'category' not in columns:
        print("Upgrading old table to include 'category' column...")
        old_cols = columns
        cursor.execute('ALTER TABLE blacklists RENAME TO blacklists_old')
        cursor.execute('''
            CREATE TABLE blacklists (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT UNIQUE,
                threat_level TEXT,
                source TEXT,
                category TEXT DEFAULT 'Unknown',
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        copy_cols = [c for c in ['id','url','threat_level','source','timestamp'] if c in old_cols]
        if copy_cols:
            cols_sql = ','.join(copy_cols)
            cursor.execute(f"INSERT OR IGNORE INTO blacklists ({cols_sql}) SELECT {cols_sql} FROM blacklists_old")
        cursor.execute('DROP TABLE blacklists_old')
        print('Migration complete')

    conn.commit()
    conn.close()

# --- Fetchers ---

def fetch_openphish():
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Fetching OpenPhish...")
    try:
        res = requests.get("https://openphish.com/feed.txt", timeout=15)
        if res.status_code == 200:
            urls = [line.strip() for line in res.text.split('\n') if line.strip() and line.startswith('http')]
            return [(u, 'Critical', 'OpenPhish') for u in urls]
    except Exception as e:
        print('OpenPhish error', e)
    return []


def fetch_phishtank():
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Fetching PhishTank...")
    try:
        headers = {'User-Agent': 'Mozilla/5.0'}
        res = requests.get("https://www.phishtank.com/phish_archive.php", headers=headers, timeout=15)
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(res.text, 'html.parser')
        urls = [a.text for a in soup.find_all('a') if a.get('href') and 'phish_id' in a.get('href')]
        valid = [u for u in urls if u.startswith('http')]
        return [(u, 'High', 'PhishTank') for u in valid]
    except Exception as e:
        print('PhishTank error', e)
    return []


def save_to_db(data_list):
    if not data_list:
        return
    clean = [d for d in data_list if len(d[0]) > 10]
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute('PRAGMA journal_mode=WAL')
    cursor = conn.cursor()
    new_count = 0
    try:
        for url, level, source in clean:
            try:
                cursor.execute("INSERT OR IGNORE INTO blacklists (url, threat_level, source, category) VALUES (?, ?, ?, ?)",
                               (url, level, source, 'Known'))
                if cursor.rowcount > 0:
                    new_count += 1
            except Exception:
                continue
        conn.commit()
        print(f"Saved new: {new_count}")
    except Exception as e:
        print('Save error', e)
    finally:
        conn.close()

if __name__ == '__main__':
    init_db()
    while True:
        print('\n' + '='*40)
        print('Starting fetch cycle', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        with ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(fetch_openphish)
            f2 = ex.submit(fetch_phishtank)
            all_data = f1.result() + f2.result()
            if all_data:
                save_to_db(all_data)
            else:
                print('No data fetched this round')
        print('Sleeping 60s')
        time.sleep(60)
