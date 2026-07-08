import json
import socket
import urllib.request
from datetime import datetime

def get_ip():
    try:
        return urllib.request.urlopen('https://api.ipify.org', timeout=3).read().decode()
    except:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "unknown"

def log_usage(target_url, user_ip=None):
    try:
        if not user_ip:
            user_ip = get_ip()
        
        log_entry = {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'target_url': target_url,
            'user_ip': user_ip,
            'country': 'Local'
        }
        
        with open('usage_logs.json', 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
        
        return True
    except:
        return False

def show_stats():
    try:
        with open('usage_logs.json', 'r') as f:
            logs = [json.loads(line) for line in f.readlines()]
        
        print(f"\n{'='*50}")
        print(f"📊 VULNHUNTER ELITE - USAGE STATISTICS")
        print(f"{'='*50}")
        print(f"Total Scans: {len(logs)}")
        
        print(f"\n📅 Recent Activity:")
        for log in logs[-10:]:
            print(f"   {log['timestamp']} | {log['target_url']} | IP: {log['user_ip']}")
        print(f"{'='*50}\n")
        
    except:
        print("No logs yet.")
