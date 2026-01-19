import os
import time
import sqlite3
import requests
import urllib.parse
import re
from datetime import datetime
from bs4 import BeautifulSoup

# --- AI AGENT & LANGCHAIN IMPORTS ---
from crewai import Agent, Task, Crew, Process, LLM
from langchain_community.tools import DuckDuckGoSearchRun

# ==========================================
# 1. API & ENVIRONMENT CONFIGURATION (VERSION FREE)
# ==========================================
# รับ Key ฟรีที่: https://aistudio.google.com/
os.environ["GEMINI_API_KEY"] = os.getenv("GEMINI_API_KEY")

# ตั้งค่าสมอง AI ให้ใช้ Gemini 1.5 Flash (ฟรีและเร็ว)
free_llm = LLM(
    model="gemini/gemini-1.5-flash",
    api_key=os.environ["GEMINI_API_KEY"]
)

# ==========================================
# 2. PHISHING & DATABASE CONFIGURATION
# ==========================================
DB_PATH = 'phishing_db.sqlite'

SAFE_TLDS = ['.go.th', '.ac.th', '.or.th', '.mi.th', '.gov', '.edu', '.int']
DANGER_KEYWORDS = [
    'login', 'verify', 'bank', 'account', 'update', 'secure', 'bonus', 
    'free', 'points', 'wallet', 'gift', 'claim', 'refund', 'tax', 
    'identity', 'kyc', 'government', 'payout', 'crypto', 'lottery', 'pwa', 'apk'
]
DANGER_TLDS = [
    '.net', '.xyz', '.online', '.top', '.vip', '.click', '.live', 
    '.cc', '.space', '.icu', '.work', '.biz', '.info', '.link', '.app'
]

# รายชื่อนามสกุลไฟล์อันตราย
MALICIOUS_EXTENSIONS = [
    '.arm', '.arm5', '.arm6', '.arm7', '.i686', '.m68k', '.mips', 
    '.mpsl', '.ppc', '.sh4', '.spc', '.x86', '.x86_64', '.bin', '.echo'
]

GLOBAL_SOURCES = {
    "OpenPhish": "https://openphish.com/feed.txt",
    "URLHaus": "https://urlhaus.abuse.ch/downloads/text/",
    "PhishStats": "https://phishstats.info/phish_score.csv"
}

TARGET_SITES_TH = [
    "https://www.antifakenewscenter.com", 
    "https://www.tcsd.go.th/news/", 
    "https://www.thaicert.or.th/news",
    "https://www.it24hrs.com/category/cyber-alert/",
    "https://www.bot.or.th/th/financial-innovation/digital-finance/cyber-security.html"
]

# ==========================================
# 3. DATABASE CORE FUNCTIONS
# ==========================================

def get_db_connection():
    """สร้างการเชื่อมต่อที่รองรับการทำงาน 24 ชม. และแก้ปัญหา Database Locked"""
    conn = sqlite3.connect(DB_PATH, timeout=60)
    conn.execute('PRAGMA journal_mode=WAL;')
    conn.execute('PRAGMA synchronous=NORMAL;')
    return conn

def audit_existing_database():
    """ตรวจสอบความถูกต้องของฐานข้อมูล (Audit Mode)"""
    print(f"🕵️‍♂️ [{datetime.now().strftime('%H:%M:%S')}] กำลัง Audit ข้อมูลมัลแวร์...")
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            search_query = " OR ".join([f"url LIKE '%{ext}%'" for ext in MALICIOUS_EXTENSIONS])
            
            cursor.execute(f'''
                INSERT OR IGNORE INTO blacklists (url, category, threat_level, source)
                SELECT url, 'Malicious-Code (Audit-Detected)', 'Critical', 'System-Retroactive-Audit'
                FROM safelists 
                WHERE {search_query}
            ''')
            moved_count = cursor.rowcount
            cursor.execute(f"DELETE FROM safelists WHERE {search_query}")
            
            conn.commit()
            if moved_count > 0:
                print(f"🚨 [Audit Alert] ย้ายมัลแวร์ไป Blacklist แล้ว {moved_count} รายการ")
            else:
                print("✅ [Audit Clean] ไม่พบข้อมูลอันตรายตกค้าง")
    except Exception as e:
        print(f"⚠️ Audit Error: {e}")

def cleanup_database():
    """ล้างข้อมูลซ้ำ ตัด URL และบีบอัดฐานข้อมูล"""
    print(f"🧹 [{datetime.now().strftime('%H:%M:%S')}] กำลัง Optimize ฐานข้อมูล...")
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            
            # ตัด URL ให้เหลือแค่ Domain
            cursor.execute('''
                UPDATE safelists 
                SET url = printf('%s://%s/', 
                    substr(url, 1, instr(url, '://') - 1), 
                    replace(
                        CASE 
                            WHEN instr(substr(url, instr(url, '://') + 3), '/') > 0 
                            THEN substr(url, instr(url, '://') + 3, instr(substr(url, instr(url, '://') + 3), '/') - 1)
                            ELSE substr(url, instr(url, '://') + 3)
                        END, 
                        'www.', ''
                    )
                )
                WHERE url LIKE 'http%/%/%'
            ''')

            cursor.execute('DELETE FROM blacklists WHERE id NOT IN (SELECT MIN(id) FROM blacklists GROUP BY url)')
            cursor.execute('DELETE FROM safelists WHERE id NOT IN (SELECT MIN(id) FROM safelists GROUP BY url)')
            
            conn.commit()
            try:
                conn.execute("VACUUM")
                print("✨ Cleanup สำเร็จ")
            except:
                print("⏭️ ข้ามการ VACUUM เนื่องจากไฟล์ถูกใช้งานอยู่")
    except Exception as e:
        print(f"⚠️ Cleanup Error: {e}")

# ==========================================
# 4. CRAWLER & AUTONOMOUS FUNCTIONS
# ==========================================

def fetch_multi_global_threats():
    """ดึงข้อมูลจากแหล่ง Threat ทั่วโลก"""
    all_links = []
    headers = {'User-Agent': 'Mozilla/5.0'}
    for name in ["OpenPhish", "URLHaus"]:
        try:
            res = requests.get(GLOBAL_SOURCES[name], headers=headers, timeout=30)
            links = [line.strip() for line in res.text.split('\n') if line.strip() and not line.startswith('#')]
            all_links.extend(links)
            print(f"✅ {name}: สำเร็จ")
        except:
            print(f"❌ {name}: ล้มเหลว")

    try:
        res = requests.get(GLOBAL_SOURCES["PhishStats"], headers=headers, timeout=30)
        for line in res.text.split('\n'):
            parts = line.split(',')
            if len(parts) > 2:
                url = parts[2].replace('"', '').strip()
                if url.startswith('http'): all_links.append(url)
        print(f"✅ PhishStats: สำเร็จ")
    except:
        print(f"❌ PhishStats: ล้มเหลว")

    return list(set(all_links))

def get_links_from_web(target_url):
    """ดึงลิงก์จากหน้าเว็บเป้าหมาย"""
    try:
        headers = {'User-Agent': 'Mozilla/5.0'}
        res = requests.get(target_url, headers=headers, timeout=20)
        soup = BeautifulSoup(res.text, 'html.parser')
        links = []
        for a in soup.find_all('a', href=True):
            full_link = urllib.parse.urljoin(target_url, a['href'])
            if full_link.startswith('http'):
                links.append(full_link)
        return list(set(links))
    except:
        return []

def autonomous_discovery():
    """ระบบค้นหาด้วยตัวเอง: ดึง Keyword จากข่าวมาค้นหาลิงก์ใหม่ๆ (Concept)"""
    print("🧠 [Autonomous Mode] กำลังวิเคราะห์ Keyword เพื่อหาแหล่งภัยคุกคามใหม่...")
    discovery_links = []
    for site in TARGET_SITES_TH:
        try:
            res = requests.get(site, timeout=15)
            soup = BeautifulSoup(res.text, 'html.parser')
            text = soup.get_text()
            found_urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', text)
            discovery_links.extend(found_urls)
        except:
            continue
    return list(set(discovery_links))

def auto_classify_and_save(url_list, source_label):
    """แยกประเภท ตัดโดเมน และบันทึก"""
    conn = get_db_connection()
    cursor = conn.cursor()
    added_s, added_b = 0, 0

    for url in url_list:
        url = url.strip().lower()
        if not url.startswith('http') or len(url) > 500: continue 
        
        try:
            parsed = urllib.parse.urlparse(url)
            netloc = parsed.netloc.replace('www.', '')
            if not netloc: continue
            
            base_url = f"{parsed.scheme}://{netloc}/"
            domain = netloc

            if any(url.endswith(ext) for ext in MALICIOUS_EXTENSIONS):
                cursor.execute('INSERT OR IGNORE INTO blacklists (url, category, threat_level, source) VALUES (?, ?, ?, ?)', 
                               (url, 'Malicious-Code', 'Critical', source_label))
                if cursor.rowcount > 0: added_b += 1
                continue

            if any(domain.endswith(tld) for tld in SAFE_TLDS):
                site_name = domain.split('.')[0].upper()
                cursor.execute('INSERT OR IGNORE INTO safelists (url, site_name, is_official, verified_by) VALUES (?, ?, ?, ?)', 
                               (base_url, site_name, 1, source_label))
                if cursor.rowcount > 0: added_s += 1
                
            elif ("Global" in source_label or any(k in domain for k in DANGER_KEYWORDS) or any(domain.endswith(tld) for tld in DANGER_TLDS)):
                cursor.execute('INSERT OR IGNORE INTO blacklists (url, category, threat_level, source) VALUES (?, ?, ?, ?)', 
                               (base_url, 'Phishing/Fraud', 'Critical', source_label))
                if cursor.rowcount > 0: added_b += 1
                    
        except:
            continue

    conn.commit()
    conn.close()
    return added_s, added_b

# ==========================================
# 5. MAIN EXECUTION (ENTRY POINT)
# ==========================================

if __name__ == "__main__":
    # --- A. INITIALIZE AI AGENT RESEARCH ---
    print("🚀 [Step 1] กำลังเริ่มการวิเคราะห์ด้วย AI Agent (Free Tier)...")
    
    # ย้ายมาไว้ตรงนี้ เพื่อให้รันเฉพาะตอนเริ่มโปรแกรม
    search_tool = DuckDuckGoSearchRun()

    researcher = Agent(
        role='Senior Research Analyst',
        goal='ค้นหาข้อมูลล่าสุดและเจาะลึกในหัวข้อ {topic}',
        backstory="คุณคือนักวิจัยที่เก่งที่สุด สามารถหาข้อมูลที่ซ่อนอยู่และวิเคราะห์ความน่าเชื่อถือได้",
        tools=[search_tool],
        llm=free_llm,  # ระบุให้ใช้สมองฟรีของ Gemini
        verbose=True,
        allow_delegation=False
    )

    research_task = Task(
        description='ค้นหาข้อมูลเกี่ยวกับ {topic} สรุปประเด็นสำคัญและแหล่งอ้างอิงทั้งหมด',
        expected_output='รายงานสรุปข้อมูลแบบละเอียดในรูปแบบ Markdown',
        agent=researcher
    )

    crew = Crew(
        agents=[researcher],
        tasks=[research_task],
        process=Process.sequential
    )

    # รัน AI Kickoff ก่อนเข้า Loop การสแกน
    result = crew.kickoff(inputs={'topic': 'เทคโนโลยีการแก้ปัญหา Database Locked ใน SQLite 2026'})
    print("\n--- AI RESEARCH RESULT ---")
    print(result)
    print("--------------------------\n")

    # --- B. INITIALIZE DATABASE TABLES ---
    if not os.path.exists(DB_PATH):
        with get_db_connection() as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS blacklists (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, category TEXT, threat_level TEXT, source TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)')
            conn.execute('CREATE TABLE IF NOT EXISTS safelists (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, site_name TEXT, is_official INTEGER, verified_by TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)')

    # --- C. MAIN SCANNING LOOP ---
    cycle = 1
    while True:
        print(f"\n🔄 --- รอบที่ {cycle} | {datetime.now().strftime('%H:%M:%S')} ---")
        
        audit_existing_database()
        
        t_s, t_b = 0, 0
        
        # 1. ค้นหาจากเว็บไทย
        for site in TARGET_SITES_TH:
            links = get_links_from_web(site)
            s, b = auto_classify_and_save(links, "Thai-Scan")
            t_s += s; t_b += b
            
        # 2. ค้นหาจากแหล่ง Global
        global_links = fetch_multi_global_threats()
        s, b = auto_classify_and_save(global_links, "Global-Feed")
        t_s += s; t_b += b
        
        # 3. ค้นหาแบบ Autonomous (ค้นหา URL แฝงในเนื้อหาข่าว)
        auto_links = autonomous_discovery()
        s, b = auto_classify_and_save(auto_links, "Autonomous-Discovery")
        t_s += s; t_b += b
        
        cleanup_database()
        
        print(f"📊 สรุป: Safelist: +{t_s} | Blacklist: +{t_b}")
        print(f"💤 พัก 15 นาที...")
        cycle += 1
        time.sleep(900)