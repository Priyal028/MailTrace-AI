import sqlite3, os
from pathlib import Path
DB=Path(__file__).resolve().parents[2]/'mailtrace.db'
def get_connection():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def create_database():
 with get_connection() as c:
  c.execute('''CREATE TABLE IF NOT EXISTS emails(id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT, sender TEXT, subject TEXT, threat_score INTEGER, threat_level TEXT, campaign_status TEXT, campaign_score INTEGER, source_ips TEXT, domains TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, report_json TEXT)''')
  cols={r['name'] for r in c.execute('PRAGMA table_info(emails)')}
  for name,typ in [('source_ips','TEXT'),('domains','TEXT'),('created_at','TEXT'),('report_json','TEXT')]:
   if name not in cols: c.execute(f'ALTER TABLE emails ADD COLUMN {name} {typ}')
